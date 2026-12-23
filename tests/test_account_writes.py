"""How this package writes a stored account.

``accounts.lock_row`` / ``lock_active`` take the row lock and read the whole
row again, the function changes the instance after that, and
``accounts.save_account`` saves the named fields. So a request never writes
back what another one changed meanwhile. A new account is made in one insert,
by ``accounts.create_account``, and is not written a second time.
"""
import ast
import re
from pathlib import Path

import stapel_auth

#: Names an account goes by in this package.
ACCOUNT = re.compile(r"(^|[._])(user|guest|survivor|owner|holder|account|member|winner|known|copy)$")
ACCOUNT_MODEL = re.compile(r"\b(User|U|UserModel|user_model|get_user_model\(\)|users_by_\w+\(.*\))(?=\.|\b$)")
LOCKS = {"lock_row", "lock_active"}

#: Functions that write one column whose value does not come from the row.
ONE_COLUMN = {
    "sessions/services.py::stamp_last_login",
}
#: Writers of a user copy at a service that does not own the accounts. Their
#: callers hold the row's lock from the decision to the write: named here,
#: with the lock each takes.
COPIES = {f"projection/copies.py::{name}" for name in ("set_active", "drop_privileges", "set_guest_flag")}
COPY_WRITERS = {
    "projection/handlers.py::apply_user_projection": "lock_user",
    "projection/reconcile.py::reconcile": "select_for_update",
    "projection/reconcile.py::reconcile_guest_flag": "select_for_update",
}
#: The one save of an account.
SAVES = {"accounts.py::save_account"}
#: ``save()`` of whole rows that are not accounts.
OTHER_ROWS = {
    "admin/views.py::ServiceAPIKeyViewSet.perform_create": {"serializer"},
    "mfa/services.py::TOTPService.confirm": {"device"},
    "sso_views.py::SSOAdminViewSet.create_org": {"ser"},
    "sso_views.py::SSOAdminViewSet.update_org": {"ser"},
    "sso_views.py::SSOAdminViewSet.upsert_config": {"ser"},
}


def _functions(root):
    """``(file::name, node)`` of every outermost function of the package."""
    def walk(node, rel, prefix):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                yield from walk(child, rel, f"{prefix}{child.name}.")
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                yield f"{rel}::{prefix}{child.name}", child
            else:
                yield from walk(child, rel, prefix)

    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root)
        if rel.parts[0] in {"tests", "migrations", "build"} or rel.parts[0].startswith("."):
            continue
        yield from walk(ast.parse(path.read_text()), rel.as_posix(), "")


def _called(node):
    return getattr(node.func, "id", getattr(node.func, "attr", ""))


def _calls(node, names):
    return [n for n in ast.walk(node) if isinstance(n, ast.Call) and _called(n) in names]


def _changes(node, target):
    """Statements under *node* that change an attribute of *target*."""
    for part in ast.walk(node):
        targets = getattr(part, "targets", None) or [getattr(part, "target", None)]
        if isinstance(part, (ast.Assign, ast.AugAssign, ast.AnnAssign)) and any(
            isinstance(t, ast.Attribute) and ast.unparse(t.value) == target for t in targets
        ):
            yield part
        elif isinstance(part, ast.Call) and (
            (_called(part) == "setattr" and ast.unparse(part.args[0]) == target)
            or (isinstance(part.func, ast.Attribute) and part.func.attr in {"set_password", "set_unusable_password"}
                and ast.unparse(part.func.value) == target)
            or (_called(part) == "promote_anonymous_session" and ast.unparse(part.args[0]) == target)
        ):
            yield part


def _lock_before(function, save, target):
    """The lock of *target* that every way to *save* passes, or ``None``: a
    statement ahead of it in one of the blocks that contain it."""
    def blocks(node):
        for part in ast.walk(node):
            for name in ("body", "orelse", "finalbody"):
                block = getattr(part, name, None)
                if isinstance(block, list):
                    yield block

    def certain(statement):
        """The calls a statement makes whichever way it goes."""
        if isinstance(statement, ast.If):
            return _calls(statement.test, LOCKS)
        if isinstance(statement, (ast.Expr, ast.Assign)):
            return _calls(statement, LOCKS)
        return []

    for block in blocks(function):
        for at, statement in enumerate(block):
            if any(part is save for part in ast.walk(statement)):
                for earlier in block[:at + 1]:
                    for call in certain(earlier):
                        if call is not save and ast.unparse(call.args[0]) == target:
                            return call
    return None


def violations(root):
    found = []
    for name, function in _functions(root):
        whole = OTHER_ROWS.get(name, set())
        aliases = {
            target.id for part in ast.walk(function) if isinstance(part, ast.Assign)
            and ACCOUNT_MODEL.search(ast.unparse(part.value)) and not isinstance(part.value, ast.Constant)
            for target in part.targets if isinstance(target, ast.Name)
        }
        for call in _calls(function, {"save"}):
            if not isinstance(call.func, ast.Attribute):
                continue
            target = ast.unparse(call.func.value)
            if target.startswith("super("):
                continue
            named = any(word.arg == "update_fields" for word in call.keywords)
            if not named and target not in whole:
                found.append(f"{name}:{call.lineno} {target}.save() without update_fields")
            if ACCOUNT.search(target) and name not in SAVES | ONE_COLUMN | COPIES:
                found.append(f"{name}:{call.lineno} {target}.save() outside save_account")
        for call in _calls(function, {"check_password"}):
            # hashers.check_password(raw, hash) is a bare name and writes nothing.
            if isinstance(call.func, ast.Attribute) and ast.unparse(call.func.value) != "hashers":
                found.append(f"{name}:{call.lineno} {ast.unparse(call.func)}() may save a new hash without the lock")
        for call in _calls(function, {"update", "bulk_update", "bulk_create", "update_or_create", "get_or_create"}):
            chain = ast.unparse(call.func)
            if ACCOUNT_MODEL.search(chain) or chain.split(".")[0] in aliases:
                found.append(f"{name}:{call.lineno} {chain}() on the account model")
        if name in SAVES | ONE_COLUMN | COPIES:
            continue
        for call in [*_calls(function, {"save_account"}), *(
            c for c in _calls(function, {"save"})
            if isinstance(c.func, ast.Attribute) and ACCOUNT.search(ast.unparse(c.func.value))
        )]:
            target = ast.unparse(call.args[0] if _called(call) == "save_account" else call.func.value)
            lock = _lock_before(function, call, target)
            if lock is None:
                found.append(f"{name}:{call.lineno} {target} is written without its lock")
                continue
            found += [
                f"{name}:{change.lineno} {target} is changed before its lock"
                for change in _changes(function, target)
                if change.lineno < lock.lineno and not _in_other_branch(function, change, lock)
            ]
    return found


def _in_other_branch(function, one, other):
    """Whether *one* and *other* are on different sides of an ``if``."""
    for part in ast.walk(function):
        if isinstance(part, ast.If):
            sides = [
                {id(n) for statement in side for n in ast.walk(statement)}
                for side in (part.body, part.orelse)
            ]
            if any(id(one) in a and id(other) in b for a, b in (sides, sides[::-1])):
                return True
    return False


def test_an_account_is_written_under_its_lock_by_named_fields():
    assert violations(Path(stapel_auth.__file__).parent) == []


def test_the_lists_name_functions_that_exist():
    names = {name for name, _ in _functions(Path(stapel_auth.__file__).parent)}
    assert SAVES | ONE_COLUMN | COPIES | set(COPY_WRITERS) | set(OTHER_ROWS) <= names


def test_the_writers_of_a_copy_hold_its_lock():
    root = Path(stapel_auth.__file__).parent
    functions = dict(_functions(root))
    writing = {
        name for name, function in functions.items()
        if name not in COPIES and _calls(function, {n.split("::")[1] for n in COPIES})
    }
    # The handler's decision helper runs inside apply_user_projection only.
    assert writing == {
        "projection/handlers.py::_settled_here",
        "projection/reconcile.py::reconcile",
        "projection/reconcile.py::reconcile_guest_flag",
    }
    assert {
        name for name, function in functions.items() if _calls(function, {"_settled_here"})
    } == {"projection/handlers.py::apply_user_projection"}
    for name, lock in COPY_WRITERS.items():
        assert _calls(functions[name], {lock}), name


def test_what_the_rule_finds(tmp_path):
    (tmp_path / "one.py").write_text(
        "def whole(user):\n    lock_row(user)\n    user.save()\n"
        "def unlocked(user):\n    save_account(user, 'email')\n"
        "def early(user):\n    user.email = 1\n    lock_active(user)\n    save_account(user, 'email')\n"
        "def one_side(user, x):\n    if x:\n        lock_row(user)\n    save_account(user, 'email')\n"
        "def queryset():\n    rows = get_user_model().objects.all()\n    rows.update(email=1)\n"
        "def new_row(thing):\n    thing.save()\n"
        "def right(user):\n    with atomic():\n        lock_active(user)\n        user.email = 1\n"
        "        save_account(user, 'email')\n"
        "def hashes(user):\n    return user.check_password('x')\n"
        "def copied(copy):\n    copy.save(update_fields=['is_active'])\n"
        "def asked(user):\n    if lock_row(user) and user.email:\n        user.email = 1\n        save_account(user, 'email')\n"
    )
    found = violations(tmp_path)
    assert {line.split("::")[1].split(":")[0] for line in found} == {
        "whole", "unlocked", "early", "one_side", "queryset", "new_row", "hashes", "copied",
    }

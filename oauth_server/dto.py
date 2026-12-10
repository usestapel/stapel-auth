"""Data transfer objects of the connected-applications API.

Plain dataclasses, free of django-oauth-toolkit and of this package's models:
``stapel_auth.urls`` imports the API views (and so these) on every host,
the authorization server installed or not.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class ConnectionScope:
    """
    One granted scope.

    Attributes:
        name: Scope name as granted. Example: read
        description: What the scope allows, in the request's language. Example: Read your data
    """
    name: str
    description: str


@dataclass
class ConnectionResource:
    """
    One resource the connection may be used at.

    Attributes:
        uri: Resource indicator (RFC 8707) as granted. Example: https://mcp.example.com/mcp
        label: Human label for it (the operator's, else its host). Example: mcp.example.com
    """
    uri: str
    label: str


@dataclass
class ConnectedApplication:
    """
    One application the user connected to the account (one consent).

    Attributes:
        id: Connection UUID; the path parameter of the disconnect call. Example: 550e8400-e29b-41d4-a716-446655440000
        client_name: The application's own name, as the consent page showed it; verified only when client_verified is true. Example: Example assistant
        client_host: Verified host of the application (its client metadata document), empty for a registered application. Example: assistant.example.com
        client_verified: Whether the name is vouched for by the operator. Example: false
        redirect_host: Host the consent answer was sent to, empty when that is an application on this device. Example: app.example.org
        on_this_device: Whether the answer went to a loopback address (an application on the user's own device). Example: false
        scopes: Granted scopes with their descriptions.
        resources: Resources the connection may be used at.
        read_only: Whether every granted scope only reads. Example: true
        consented_at: When the user allowed it. Example: 2026-12-01T10:00:00Z
        last_used_at: Last refresh or token exchange. Example: 2026-12-02T08:30:00Z
        expires_at: Absolute end, never moved. Example: 2027-03-01T10:00:00Z
        idle_expires_at: When it ends unless used again (never past expires_at). Example: 2027-01-01T08:30:00Z
        approved_ip: Address of the browser that allowed it; null once ended. Example: 203.0.113.7
        approved_user_agent: Browser that allowed it; empty once ended. Example: Mozilla/5.0
        status: active or ended. Example: active
        ended_at: When it ended; null while active. Example: null
        end_reason: Why it ended (user_revoked, revoke_all, session_compromised, account_deactivated, token_replay, client_revoked, absolute_expired, idle_expired, principal_refused); empty while active. Example: ""
        revocation_pending: Ended, but a delegated token minted for it could not yet be revoked everywhere (the revocation store refused); retried until written or expired, at most 300 seconds. Example: false
    """
    id: str
    client_name: str
    client_host: str
    client_verified: bool = field(metadata={'example': False})
    redirect_host: str = ""
    on_this_device: bool = field(default=False, metadata={'example': False})
    scopes: list[ConnectionScope] = field(default_factory=list)
    resources: list[ConnectionResource] = field(default_factory=list)
    read_only: bool = False
    consented_at: str = ""
    last_used_at: Optional[str] = None
    expires_at: str = ""
    idle_expires_at: Optional[str] = None
    approved_ip: Optional[str] = None
    approved_user_agent: str = ""
    status: str = "active"
    ended_at: Optional[str] = None
    end_reason: str = ""
    revocation_pending: bool = field(default=False, metadata={'example': False})


@dataclass
class ConnectedApplicationList:
    """
    The signed-in user's connected applications.

    Attributes:
        connections: Active connections, newest first; with include=ended, then the ended ones still kept (RETENTION_DAYS, 30 by default), newest end first.
        ended_truncated: True when more ended connections are kept than the list carries. Example: false
    """
    connections: list[ConnectedApplication] = field(default_factory=list)
    ended_truncated: bool = field(default=False, metadata={'example': False})


@dataclass
class ConnectionActivityItem:
    """
    Reads of one connected application in one minute, counted: one service, route, object and outcome.

    Attributes:
        connection_id: The connection that read. Example: 550e8400-e29b-41d4-a716-446655440000
        service: The service that answered (its service name); empty for an overflow row. Example: recordings
        route: The service's name for what was read (a route name, never a path or a query); the screen maps it to a label, an unknown one reads as "read data"; empty for an overflow row. Example: recording-transcript
        object_id: The object read (the first identifier of the request's path), null for a list and for an overflow row. Example: 7d1f3c2e-8a4b-4c6d-9e0f-1a2b3c4d5e6f
        workspace_id: The workspace the request named, null when it named none. Example: null
        outcome: ok (answered), refused (outside the granted access), error, or overflow (more distinct reads in this minute than are kept one by one, counted together). Example: ok
        count: Reads of this kind in this minute. Example: 3
        first_at: The first of them. Example: 2026-12-02T08:30:04Z
        last_at: The last of them. Example: 2026-12-02T08:30:41Z
    """
    connection_id: str
    service: str
    route: str
    object_id: Optional[str] = None
    workspace_id: Optional[str] = None
    outcome: str = "ok"
    count: int = 1
    first_at: str = ""
    last_at: str = ""


@dataclass
class ConnectionActivityTrimmed:
    """
    Activity of one connection that is no longer kept because the connection reached its row limit.

    Attributes:
        connection_id: The connection. Example: 550e8400-e29b-41d4-a716-446655440000
        rows: Rows removed, oldest written first. Example: 12
        last_at: The latest time any removed row recorded. Example: 2026-12-02T08:30:41Z
    """
    connection_id: str
    rows: int
    last_at: Optional[str] = None


@dataclass
class ConnectionActivityPage:
    """
    One page of the activity log, newest first.

    Attributes:
        items: Activity rows of this page.
        next_anchor: Pass back as anchor for the next (older) page; null on the last one. Example: null
        prev_anchor: Pass back as anchor with direction=prev for the previous (newer) page; null on the first one. Example: null
        has_next: Whether older rows exist. Example: false
        has_prev: Whether newer rows exist. Example: false
        count: Rows in this page. Example: 1
        trimmed: For each connection in scope that reached its row limit, how many older rows were removed and the latest time they recorded; empty when none was, or when that time is past RETENTION_DAYS.
    """
    items: list[ConnectionActivityItem] = field(default_factory=list)
    next_anchor: Optional[str] = None
    prev_anchor: Optional[str] = None
    has_next: bool = field(default=False, metadata={'example': False})
    has_prev: bool = field(default=False, metadata={'example': False})
    count: int = 0
    trimmed: list[ConnectionActivityTrimmed] = field(default_factory=list)

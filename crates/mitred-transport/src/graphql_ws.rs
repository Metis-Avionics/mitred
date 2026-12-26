//! GraphQL over WebSocket (`graphql-transport-ws` subprotocol, the
//! enisdenjo/graphql-ws protocol): validated message shapes plus a
//! fail-closed server-side session state machine.
//!
//! This is the protocol core async-graphql's subscription support
//! will sit behind at wiring time; it deliberately does not execute
//! GraphQL. What it proves: message shapes validate, out-of-order
//! messages are refused with the protocol's close codes, and no
//! subscription can emit before the caller has authorised both the
//! connection and that subscription.
//!
//! Protocol summary (graphql-ws PROTOCOL.md):
//! - Client opens with `connection_init` (auth material, if any, in
//!   `payload` — browsers cannot set WebSocket headers). Server
//!   answers `connection_ack`, or closes `4403` to refuse (e.g.
//!   failed auth). A second init closes `4429`; no init within the
//!   wiring layer's timeout closes `4408`.
//! - `subscribe {id, payload:{query, variables?, operationName?}}`
//!   only after ack; before ack the socket closes `4401`. Reusing a
//!   live operation id closes `4409`.
//! - Server streams `next {id, payload}` (execution results; field
//!   errors ride inside `next`), or `error {id, payload:[...]}`
//!   when the operation cannot start (terminates the id, no
//!   `complete` follows), then `complete {id}` when done. Client
//!   `complete {id}` cancels; the id may then be reused.
//! - `ping`/`pong` either direction, any time; a ping is answered
//!   with a pong echoing its payload.
//! - Anything unparseable or of unknown type closes `4400`.
//!
//! Auth boundary: [`GraphqlWsSession`] never acks on its own. Init
//! parks the session in `AwaitingAuth` and exposes the payload; the
//! caller checks credentials and calls
//! [`GraphqlWsSession::authorise_init`]. Likewise each subscription
//! parks in `Pending` until
//! [`GraphqlWsSession::authorise_subscription`]; `next` for a
//! pending or unknown id is a typed refusal, so a wiring bug cannot
//! leak data ahead of authorisation.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;

/// WebSocket subprotocol name to negotiate at upgrade (wiring layer).
pub const GRAPHQL_WS_SUBPROTOCOL: &str = "graphql-transport-ws";

/// Close code: invalid message (unparseable / unknown type / shape).
pub const CLOSE_INVALID_MESSAGE: u16 = 4400;
/// Close code: operation attempted before `connection_ack`.
pub const CLOSE_UNAUTHORIZED: u16 = 4401;
/// Close code: server refuses the connection (e.g. auth failure).
pub const CLOSE_FORBIDDEN: u16 = 4403;
/// Close code: `connection_init` not received in time (wiring timer).
pub const CLOSE_INIT_TIMEOUT: u16 = 4408;
/// Close code: subscriber id already in use.
pub const CLOSE_SUBSCRIBER_EXISTS: u16 = 4409;
/// Close code: more than one `connection_init`.
pub const CLOSE_TOO_MANY_INIT: u16 = 4429;

/// Bounds, enforced at parse/validate time.
const MAX_ID_LEN: usize = 128;
const MAX_QUERY_LEN: usize = 64 * 1024;
const MAX_MESSAGE_LEN: usize = 256 * 1024;

/// Client → server messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClientMessage {
    /// First message; `payload` conventionally carries auth.
    ConnectionInit {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<Value>,
    },
    /// Liveness probe; answered with `pong` echoing the payload.
    Ping {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<Value>,
    },
    /// Answer to a server ping; no reply.
    Pong {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<Value>,
    },
    /// Start an operation (query/mutation = one result + complete;
    /// subscription = a stream of results).
    Subscribe {
        id: String,
        payload: SubscribePayload,
    },
    /// Cancel an operation; id becomes reusable.
    Complete { id: String },
}

/// The `subscribe` payload: a GraphQL operation request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscribePayload {
    /// GraphQL document text. Validated for shape/bounds here;
    /// parsing/execution is async-graphql's at wiring time.
    pub query: String,
    /// Variables object, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variables: Option<Value>,
    /// Operation name, if the document holds several.
    #[serde(
        default,
        rename = "operationName",
        skip_serializing_if = "Option::is_none"
    )]
    pub operation_name: Option<String>,
    /// Protocol extensions, passed through untouched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Value>,
}

/// Server → client messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ServerMessage {
    /// Connection accepted; operations may start. Payload must
    /// never echo credentials back.
    ConnectionAck {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<Value>,
    },
    /// Liveness probe from the server.
    Ping {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<Value>,
    },
    /// Answer to a client ping, echoing its payload.
    Pong {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<Value>,
    },
    /// One execution result for `id`.
    Next {
        id: String,
        payload: ExecutionResult,
    },
    /// Operation could not start; terminates `id` (no `complete`).
    Error {
        id: String,
        payload: Vec<GraphQLError>,
    },
    /// Operation finished; id becomes reusable.
    Complete { id: String },
}

/// A GraphQL execution result (the `next` payload).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionResult {
    /// Result data; absent/null when execution produced none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    /// Field errors, if any (they ride inside `next`, per protocol).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<GraphQLError>>,
    /// Extensions, passed through untouched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Value>,
}

/// A GraphQL error object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphQLError {
    /// Human-readable message; must not be empty.
    pub message: String,
    /// Source locations, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locations: Option<Vec<ErrorLocation>>,
    /// Response path, if the error is field-scoped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<Vec<Value>>,
    /// Extensions (error codes etc.), passed through untouched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Value>,
}

/// One source location in a GraphQL document (1-based).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorLocation {
    pub line: u32,
    pub column: u32,
}

fn validate_id(id: &str) -> Result<(), ProtocolError> {
    if id.is_empty() || id.len() > MAX_ID_LEN || id.chars().any(char::is_control) {
        return Err(ProtocolError::close(
            CLOSE_INVALID_MESSAGE,
            format!("invalid operation id {id:?}"),
        ));
    }
    Ok(())
}

/// GraphQL `Name` grammar: `[_A-Za-z][_0-9A-Za-z]*`.
fn is_graphql_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c == '_' || c.is_ascii_alphabetic() => {}
        _ => return false,
    }
    chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

impl SubscribePayload {
    fn validate(&self) -> Result<(), ProtocolError> {
        if self.query.trim().is_empty() {
            return Err(ProtocolError::close(
                CLOSE_INVALID_MESSAGE,
                "subscribe payload query must not be empty".to_owned(),
            ));
        }
        if self.query.len() > MAX_QUERY_LEN {
            return Err(ProtocolError::close(
                CLOSE_INVALID_MESSAGE,
                format!(
                    "subscribe query is {} bytes, over the {MAX_QUERY_LEN}-byte bound",
                    self.query.len()
                ),
            ));
        }
        if let Some(variables) = &self.variables
            && !variables.is_object()
            && !variables.is_null()
        {
            return Err(ProtocolError::close(
                CLOSE_INVALID_MESSAGE,
                "subscribe variables must be an object".to_owned(),
            ));
        }
        if let Some(name) = &self.operation_name
            && !is_graphql_name(name)
        {
            return Err(ProtocolError::close(
                CLOSE_INVALID_MESSAGE,
                format!("operationName {name:?} is not a GraphQL name"),
            ));
        }
        Ok(())
    }
}

impl GraphQLError {
    fn validate(&self) -> Result<(), ProtocolError> {
        if self.message.trim().is_empty() {
            return Err(ProtocolError::refused(
                "GraphQL error message must not be empty".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Parse and validate one client message from wire text.
///
/// # Errors
/// [`ProtocolError`] with close code 4400 for oversize, unparseable,
/// unknown-type or shape-invalid messages — per protocol the socket
/// closes; there is no "ignore and continue" for garbage.
pub fn parse_client_message(text: &str) -> Result<ClientMessage, ProtocolError> {
    if text.len() > MAX_MESSAGE_LEN {
        return Err(ProtocolError::close(
            CLOSE_INVALID_MESSAGE,
            format!(
                "message is {} bytes, over the {MAX_MESSAGE_LEN}-byte bound",
                text.len()
            ),
        ));
    }
    let message: ClientMessage = serde_json::from_str(text).map_err(|e| {
        ProtocolError::close(
            CLOSE_INVALID_MESSAGE,
            format!("invalid message received: {e}"),
        )
    })?;
    match &message {
        ClientMessage::Subscribe { id, payload } => {
            validate_id(id)?;
            payload.validate()?;
        }
        ClientMessage::Complete { id } => validate_id(id)?,
        _ => {}
    }
    Ok(message)
}

/// Parse and validate one server message (client-side symmetry, and
/// how tests round-trip what the session emits).
///
/// # Errors
/// [`ProtocolError`] with close code 4400 on invalid input.
pub fn parse_server_message(text: &str) -> Result<ServerMessage, ProtocolError> {
    if text.len() > MAX_MESSAGE_LEN {
        return Err(ProtocolError::close(
            CLOSE_INVALID_MESSAGE,
            format!(
                "message is {} bytes, over the {MAX_MESSAGE_LEN}-byte bound",
                text.len()
            ),
        ));
    }
    let message: ServerMessage = serde_json::from_str(text).map_err(|e| {
        ProtocolError::close(
            CLOSE_INVALID_MESSAGE,
            format!("invalid message received: {e}"),
        )
    })?;
    match &message {
        ServerMessage::Next { id, payload } => {
            validate_id(id)?;
            if let Some(errors) = &payload.errors {
                for error in errors {
                    error.validate()?;
                }
            }
        }
        ServerMessage::Error { id, payload } => {
            validate_id(id)?;
            if payload.is_empty() {
                return Err(ProtocolError::close(
                    CLOSE_INVALID_MESSAGE,
                    "error payload must carry at least one GraphQL error".to_owned(),
                ));
            }
            for error in payload {
                error.validate()?;
            }
        }
        ServerMessage::Complete { id } => validate_id(id)?,
        _ => {}
    }
    Ok(message)
}

/// Serialise a server message to wire text (deterministic field
/// order via serde struct order).
///
/// # Errors
/// [`ProtocolError`] (no close code) if serialisation fails.
pub fn serialise_server_message(message: &ServerMessage) -> Result<String, ProtocolError> {
    serde_json::to_string(message)
        .map_err(|e| ProtocolError::refused(format!("message serialise: {e}")))
}

/// Serialise a client message to wire text.
///
/// # Errors
/// [`ProtocolError`] (no close code) if serialisation fails.
pub fn serialise_client_message(message: &ClientMessage) -> Result<String, ProtocolError> {
    serde_json::to_string(message)
        .map_err(|e| ProtocolError::refused(format!("message serialise: {e}")))
}

/// Session lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// No `connection_init` yet. Only init/ping/pong are legal.
    AwaitingInit,
    /// Init received; caller is checking credentials. Nothing may
    /// be acked or subscribed until it decides.
    AwaitingAuth,
    /// Acked; operations may start.
    Ready,
    /// Terminal: protocol violation or caller close. Everything is
    /// refused from here.
    Closed,
}

/// Per-operation lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscriptionState {
    /// Subscribed but not yet authorised by the caller; `next` is
    /// refused in this state.
    Pending,
    /// Authorised; results may flow.
    Active,
}

/// Server-side graphql-ws session state machine. Pure: messages in,
/// messages (or typed refusals) out; the wiring layer owns the
/// socket, the init timeout, and actually executing operations.
#[derive(Debug)]
pub struct GraphqlWsSession {
    state: SessionState,
    init_payload: Option<Value>,
    subscriptions: BTreeMap<String, (SubscriptionState, SubscribePayload)>,
}

impl Default for GraphqlWsSession {
    fn default() -> Self {
        Self::new()
    }
}

impl GraphqlWsSession {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: SessionState::AwaitingInit,
            init_payload: None,
            subscriptions: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn state(&self) -> SessionState {
        self.state
    }

    /// The parked `connection_init` payload while `AwaitingAuth`
    /// (where auth material conventionally lives). The caller reads
    /// it, checks credentials, then calls
    /// [`Self::authorise_init`]. Treat as secret-bearing: never log
    /// it, never put it in the event log, never echo it in the ack.
    #[must_use]
    pub fn pending_init_payload(&self) -> Option<&Value> {
        if self.state == SessionState::AwaitingAuth {
            self.init_payload.as_ref()
        } else {
            None
        }
    }

    /// Live operation ids and their states (deterministic order).
    #[must_use]
    pub fn subscriptions(&self) -> Vec<(&str, SubscriptionState)> {
        self.subscriptions
            .iter()
            .map(|(id, (state, _))| (id.as_str(), *state))
            .collect()
    }

    /// The parked subscribe payload for `id` (what the caller
    /// authorises against: query, variables, operation name).
    #[must_use]
    pub fn subscription_payload(&self, id: &str) -> Option<&SubscribePayload> {
        self.subscriptions.get(id).map(|(_, payload)| payload)
    }

    /// Handle one client message; returns server messages to send
    /// (possibly none — e.g. init parks for auth, pong is silent).
    ///
    /// # Errors
    /// [`ProtocolError`] with the protocol close code for fatal
    /// violations (4401 subscribe-before-ack, 4409 duplicate id,
    /// 4429 second init); the session is `Closed` afterwards and
    /// the wiring layer closes the socket with that code. Non-fatal
    /// refusals carry no close code and leave state unchanged.
    pub fn handle_client(
        &mut self,
        message: ClientMessage,
    ) -> Result<Vec<ServerMessage>, ProtocolError> {
        if self.state == SessionState::Closed {
            return Err(ProtocolError::refused(
                "session is closed; message refused".to_owned(),
            ));
        }
        match message {
            ClientMessage::ConnectionInit { payload } => {
                if self.state != SessionState::AwaitingInit {
                    self.state = SessionState::Closed;
                    return Err(ProtocolError::close(
                        CLOSE_TOO_MANY_INIT,
                        "too many initialisation requests".to_owned(),
                    ));
                }
                self.init_payload = payload;
                self.state = SessionState::AwaitingAuth;
                Ok(Vec::new())
            }
            ClientMessage::Ping { payload } => Ok(vec![ServerMessage::Pong { payload }]),
            ClientMessage::Pong { .. } => Ok(Vec::new()),
            ClientMessage::Subscribe { id, payload } => {
                if self.state != SessionState::Ready {
                    self.state = SessionState::Closed;
                    return Err(ProtocolError::close(
                        CLOSE_UNAUTHORIZED,
                        "subscribe before connection_ack".to_owned(),
                    ));
                }
                if self.subscriptions.contains_key(&id) {
                    self.state = SessionState::Closed;
                    return Err(ProtocolError::close(
                        CLOSE_SUBSCRIBER_EXISTS,
                        format!("subscriber for {id} already exists"),
                    ));
                }
                self.subscriptions
                    .insert(id, (SubscriptionState::Pending, payload));
                Ok(Vec::new())
            }
            ClientMessage::Complete { id } => {
                // Client cancel. Unknown id is ignored per protocol
                // (it may race a server-side complete); known id is
                // dropped and becomes reusable. No reply either way.
                self.subscriptions.remove(&id);
                Ok(Vec::new())
            }
        }
    }

    /// Caller auth decision for the parked init. `authorised` sends
    /// `connection_ack` (payload must not echo credentials);
    /// refusal closes the session with 4403.
    ///
    /// # Errors
    /// [`ProtocolError`] 4403 on refusal; non-fatal refusal if the
    /// session is not awaiting auth (caller bug, state unchanged).
    pub fn authorise_init(
        &mut self,
        authorised: bool,
        ack_payload: Option<Value>,
    ) -> Result<ServerMessage, ProtocolError> {
        if self.state != SessionState::AwaitingAuth {
            return Err(ProtocolError::refused(
                "authorise_init called while not awaiting auth".to_owned(),
            ));
        }
        // Auth material is dropped either way once decided.
        self.init_payload = None;
        if !authorised {
            self.state = SessionState::Closed;
            return Err(ProtocolError::close(
                CLOSE_FORBIDDEN,
                "connection refused".to_owned(),
            ));
        }
        self.state = SessionState::Ready;
        Ok(ServerMessage::ConnectionAck {
            payload: ack_payload,
        })
    }

    /// Caller auth decision for one pending subscription.
    /// Authorising activates it (results may flow). Refusing emits
    /// the protocol `error` for that id and drops it — the operation
    /// never starts, and no `complete` follows an `error`.
    ///
    /// # Errors
    /// Non-fatal [`ProtocolError`] if `id` is unknown or not
    /// pending, or the refusal errors are themselves invalid.
    pub fn authorise_subscription(
        &mut self,
        id: &str,
        authorised: bool,
        refusal_errors: Vec<GraphQLError>,
    ) -> Result<Option<ServerMessage>, ProtocolError> {
        match self.subscriptions.get(id) {
            None => {
                return Err(ProtocolError::refused(format!(
                    "authorise_subscription for unknown id {id:?}"
                )));
            }
            Some((SubscriptionState::Active, _)) => {
                return Err(ProtocolError::refused(format!(
                    "subscription {id:?} is already active"
                )));
            }
            Some((SubscriptionState::Pending, _)) => {}
        }
        if authorised {
            if let Some((state, _)) = self.subscriptions.get_mut(id) {
                *state = SubscriptionState::Active;
            }
            Ok(None)
        } else {
            if refusal_errors.is_empty() {
                return Err(ProtocolError::refused(
                    "refusing a subscription requires at least one GraphQL error".to_owned(),
                ));
            }
            for error in &refusal_errors {
                error.validate()?;
            }
            self.subscriptions.remove(id);
            Ok(Some(ServerMessage::Error {
                id: id.to_owned(),
                payload: refusal_errors,
            }))
        }
    }

    /// Emit one execution result for an active subscription.
    ///
    /// # Errors
    /// Non-fatal [`ProtocolError`] if `id` is unknown, still
    /// pending authorisation, or the result's errors are invalid.
    /// This is the fail-closed seam: data cannot flow ahead of
    /// authorisation even if the wiring layer tries.
    pub fn next(&self, id: &str, payload: ExecutionResult) -> Result<ServerMessage, ProtocolError> {
        self.require_active(id)?;
        if let Some(errors) = &payload.errors {
            for error in errors {
                error.validate()?;
            }
        }
        Ok(ServerMessage::Next {
            id: id.to_owned(),
            payload,
        })
    }

    /// Terminate an operation with `error` (could not start / fatal
    /// operation error). Drops the id; no `complete` follows.
    ///
    /// # Errors
    /// Non-fatal [`ProtocolError`] if `id` is unknown or `errors`
    /// is empty/invalid.
    pub fn error(
        &mut self,
        id: &str,
        errors: Vec<GraphQLError>,
    ) -> Result<ServerMessage, ProtocolError> {
        if !self.subscriptions.contains_key(id) {
            return Err(ProtocolError::refused(format!(
                "error for unknown id {id:?}"
            )));
        }
        if errors.is_empty() {
            return Err(ProtocolError::refused(
                "error requires at least one GraphQL error".to_owned(),
            ));
        }
        for error in &errors {
            error.validate()?;
        }
        self.subscriptions.remove(id);
        Ok(ServerMessage::Error {
            id: id.to_owned(),
            payload: errors,
        })
    }

    /// Terminate an operation normally with `complete`. Drops the
    /// id, which becomes reusable.
    ///
    /// # Errors
    /// Non-fatal [`ProtocolError`] if `id` is unknown (e.g. `next`
    /// or `complete` after the client already cancelled).
    pub fn complete(&mut self, id: &str) -> Result<ServerMessage, ProtocolError> {
        if self.subscriptions.remove(id).is_none() {
            return Err(ProtocolError::refused(format!(
                "complete for unknown id {id:?}"
            )));
        }
        Ok(ServerMessage::Complete { id: id.to_owned() })
    }

    /// Server-initiated ping (wiring layer's liveness timer).
    ///
    /// # Errors
    /// Non-fatal [`ProtocolError`] if the session is closed.
    pub fn ping(&self, payload: Option<Value>) -> Result<ServerMessage, ProtocolError> {
        if self.state == SessionState::Closed {
            return Err(ProtocolError::refused(
                "session is closed; ping refused".to_owned(),
            ));
        }
        Ok(ServerMessage::Ping { payload })
    }

    /// Close the session (socket gone, caller shutdown). Terminal
    /// and idempotent; all subscriptions are dropped.
    pub fn close(&mut self) {
        self.state = SessionState::Closed;
        self.init_payload = None;
        self.subscriptions.clear();
    }

    fn require_active(&self, id: &str) -> Result<(), ProtocolError> {
        match self.subscriptions.get(id) {
            None => Err(ProtocolError::refused(format!(
                "message for unknown id {id:?} (never subscribed, completed, or cancelled)"
            ))),
            Some((SubscriptionState::Pending, _)) => Err(ProtocolError::refused(format!(
                "subscription {id:?} is pending authorisation; results refused"
            ))),
            Some((SubscriptionState::Active, _)) => Ok(()),
        }
    }
}

/// Protocol refusal. `close_code: Some(..)` is fatal — the wiring
/// layer closes the socket with that code and reason. `None` is a
/// refused operation with the session left intact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolError {
    /// WebSocket close code for fatal violations.
    pub close_code: Option<u16>,
    /// Reason (close reason / diagnostic). Never contains secrets:
    /// messages here name ids and shapes, not payloads.
    pub reason: String,
}

impl ProtocolError {
    fn close(code: u16, reason: String) -> Self {
        Self {
            close_code: Some(code),
            reason,
        }
    }

    fn refused(reason: String) -> Self {
        Self {
            close_code: None,
            reason,
        }
    }

    /// True when the socket must close with [`Self::close_code`].
    #[must_use]
    pub const fn is_fatal(&self) -> bool {
        self.close_code.is_some()
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.close_code {
            Some(code) => write!(f, "graphql-ws close {code}: {}", self.reason),
            None => write!(f, "graphql-ws refused: {}", self.reason),
        }
    }
}

impl std::error::Error for ProtocolError {}

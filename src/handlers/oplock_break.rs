//! OPLOCK_BREAK handler (MS-SMB2 3.3.5.22): lease break acknowledgments.
//! The server grants no oplocks, so no oplock acknowledgment matches a
//! break in progress. A lease acknowledgment first waits, off the reader, for
//! this connection's WRITEs queued on the opens under the lease.

use std::sync::Arc;

use crate::proto::header::Smb2Header;
use crate::proto::messages::oplock_break::OplockBreakAck;
use crate::proto::messages::{Dialect, LeaseBreakAck, LeaseBreakResponse};

use crate::conn::lanes::{tickets_leased, wait_turn};
use crate::conn::pending::stopped;
use crate::conn::state::Connection;
use crate::dispatch::HandlerResponse;
use crate::files::LeaseId;
use crate::handlers::shared::{lookup_open, lookup_session_tree};
use crate::handlers::{Outcome, Pending};
use crate::ntstatus;
use crate::server::ServerState;

/// StructureSize of an oplock break acknowledgment.
const OPLOCK_ACK_SIZE: u16 = 24;
/// StructureSize of a lease break acknowledgment.
const LEASE_ACK_SIZE: u16 = 36;

/// The response to a lease break acknowledgment: it moves the lease on and
/// holds back a further break until the response is sent.
fn ack_reply(server: &ServerState, id: LeaseId, ack: &LeaseBreakAck) -> HandlerResponse {
    match server.leases.acknowledge(id, ack.lease_state) {
        Ok((state, breaks)) => {
            let mut buf = Vec::new();
            LeaseBreakResponse {
                structure_size: LEASE_ACK_SIZE,
                reserved: 0,
                flags: 0,
                lease_key: ack.lease_key,
                lease_state: state.bits(),
                lease_duration: 0,
            }
            .write_to(&mut buf)
            .expect("encoding into a Vec cannot fail");
            // A further break follows the response.
            let mut response = HandlerResponse::ok(buf);
            response.after_send.push(Box::new(breaks));
            response
        }
        Err(status) => HandlerResponse::err(status),
    }
}

pub async fn handle(
    server: &Arc<ServerState>,
    conn: &Arc<Connection>,
    hdr: &Smb2Header,
    body: &[u8],
    retained: usize,
) -> Outcome {
    let tree = match lookup_session_tree(conn, hdr).await {
        Ok(t) => t,
        Err(status) => return Outcome::Done(HandlerResponse::err(status)),
    };
    let structure_size = body.get(..2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let dialect = *conn.dialect.read().await;
    let response = match structure_size {
        // MS-SMB2 3.3.5.22.2.
        Some(LEASE_ACK_SIZE) if dialect != Some(Dialect::Smb202) => {
            let Ok(ack) = LeaseBreakAck::parse(body) else {
                return Outcome::Done(HandlerResponse::err(ntstatus::STATUS_INVALID_PARAMETER));
            };
            let id = LeaseId {
                client: *conn.client_guid.read().await,
                key: ack.lease_key,
            };
            // The WRITEs this connection queued on the lease's opens come
            // first, so the open the break holds back sees them. The wait
            // runs off the reader; without room to wait, or after the
            // ceiling, the ack goes on unordered.
            let busy = conn.lanes.busy(None);
            if !busy.is_empty() {
                let tickets = tickets_leased(conn, id, busy).await;
                if !tickets.is_empty()
                    && let Some((op, mut stop)) = conn.pending.reserve(hdr, None, retained)
                {
                    let (server, conn) = (Arc::clone(server), Arc::clone(conn));
                    let work = async move {
                        // A stop is not a refusal: the ack still goes through,
                        // or the lease stays breaking until its timeout.
                        tokio::select! {
                            biased;
                            _ = stopped(&mut stop) => {}
                            _ = wait_turn(&tickets, &conn) => {}
                        }
                        ack_reply(&server, id, &ack)
                    };
                    return Outcome::Pending(Pending {
                        op,
                        work: Box::pin(work),
                    });
                }
            }
            ack_reply(server, id, &ack)
        }
        // MS-SMB2 3.3.5.22.1: no open, or an open with no break pending.
        Some(OPLOCK_ACK_SIZE | LEASE_ACK_SIZE) => {
            let Ok(ack) = OplockBreakAck::parse(body) else {
                return Outcome::Done(HandlerResponse::err(ntstatus::STATUS_INVALID_PARAMETER));
            };
            if lookup_open(&tree, ack.file_id).await.is_none() {
                return Outcome::Done(HandlerResponse::err(ntstatus::STATUS_FILE_CLOSED));
            }
            HandlerResponse::err(ntstatus::STATUS_INVALID_DEVICE_STATE)
        }
        _ => HandlerResponse::err(ntstatus::STATUS_INVALID_PARAMETER),
    };
    Outcome::Done(response)
}

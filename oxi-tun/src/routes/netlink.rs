//! Synchronous rtnetlink updates and policy rule dumps.

use netlink_packet_core::{
    NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST, NLMSG_ERROR, NetlinkBuffer,
    NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::RouteNetlinkMessage;
use netlink_sys::{Socket, protocols::NETLINK_ROUTE};
use std::io;

fn retry_interrupted<T>(
    mut operation: impl FnMut() -> io::Result<T>,
) -> io::Result<T> {
    loop {
        match operation() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

fn request(message: RouteNetlinkMessage, flags: u16) -> io::Result<Socket> {
    let mut message = NetlinkMessage::from(message);
    message.header.flags = NLM_F_REQUEST | flags;
    message.header.sequence_number = 1;
    message.finalize();
    let mut buf = vec![0; message.buffer_len()];
    message.serialize(&mut buf);
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    socket.bind_auto()?;
    retry_interrupted(|| socket.send(&buf, 0))?;
    Ok(socket)
}

fn receive<'a>(socket: &Socket, buf: &'a mut [u8]) -> io::Result<&'a [u8]> {
    let n = retry_interrupted(|| socket.recv(&mut &mut buf[..], 0))?;
    if n < 16 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(&buf[..n])
}

fn next_message<'a>(rest: &mut &'a [u8]) -> io::Result<NetlinkBuffer<&'a [u8]>> {
    let message = NetlinkBuffer::new_checked(*rest)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let len = message.length() as usize;
    *rest = rest.get(len.next_multiple_of(4)..).unwrap_or_default();
    Ok(message)
}

pub(super) fn transact(message: RouteNetlinkMessage, flags: u16) -> io::Result<()> {
    let socket = request(message, NLM_F_ACK | flags)?;
    let mut buf = [0; 4096];
    loop {
        let mut rest = receive(&socket, &mut buf)?;
        while !rest.is_empty() {
            let message = next_message(&mut rest)?;
            if message.message_type() == NLMSG_ERROR {
                let code = message
                    .payload()
                    .first_chunk::<4>()
                    .ok_or(io::ErrorKind::InvalidData)?;
                return match i32::from_ne_bytes(*code) {
                    0 => Ok(()),
                    code => Err(io::Error::from_raw_os_error(code.wrapping_neg())),
                };
            }
        }
    }
}

pub(super) fn dump_messages(
    message: RouteNetlinkMessage,
) -> io::Result<Vec<RouteNetlinkMessage>> {
    let socket = request(message, NLM_F_DUMP)?;
    let mut out = Vec::new();
    let mut buf = vec![0; 64 * 1024];
    loop {
        let mut rest = receive(&socket, &mut buf)?;
        while !rest.is_empty() {
            let header = next_message(&mut rest)?;
            let typ = header.message_type();
            let message = NetlinkMessage::<RouteNetlinkMessage>::deserialize(
                &header.buffer[..header.length() as usize],
            );
            // One message the crate cannot decode (such as a rule with a
            // `tun_id`) must not hide the others. A control message
            // (`NLMSG_DONE`, `NLMSG_ERROR`) ends the dump, decoded or not.
            let message = match message {
                Ok(message) => message,
                Err(e) if typ < 16 => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        e.to_string(),
                    ));
                }
                Err(e) => {
                    tracing::debug!("skipping undecodable netlink message: {e}");
                    continue;
                }
            };
            match message.payload {
                // A dump can also end with an error code here.
                NetlinkPayload::Done(done) if done.code < 0 => {
                    return Err(io::Error::from_raw_os_error(
                        done.code.wrapping_neg(),
                    ));
                }
                NetlinkPayload::Done(_) => return Ok(out),
                NetlinkPayload::Error(e) => {
                    return Err(match e.code {
                        Some(code) => {
                            io::Error::from_raw_os_error(code.get().wrapping_neg())
                        }
                        None => io::ErrorKind::InvalidData.into(),
                    });
                }
                NetlinkPayload::InnerMessage(inner) => out.push(inner),
                _ => {}
            }
        }
    }
}

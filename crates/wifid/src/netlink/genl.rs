//! Generic netlink: resolving a family's id and multicast groups.

use super::{MsgBuilder, NlSocket, attrs, get_str, get_u16, get_u32};
use std::collections::HashMap;
use std::io;

const GENL_ID_CTRL: u16 = 16;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const CTRL_ATTR_MCAST_GROUPS: u16 = 7;
const CTRL_ATTR_MCAST_GRP_NAME: u16 = 1;
const CTRL_ATTR_MCAST_GRP_ID: u16 = 2;

pub fn genlmsghdr(cmd: u8) -> [u8; 4] {
    [cmd, 1, 0, 0]
}

pub struct Family {
    pub id: u16,
    pub groups: HashMap<String, u32>,
}

pub async fn resolve(sock: &mut NlSocket, name: &str) -> io::Result<Family> {
    let mut m = MsgBuilder::new(GENL_ID_CTRL, 0).header(&genlmsghdr(CTRL_CMD_GETFAMILY));
    let mut cname = name.as_bytes().to_vec();
    cname.push(0);
    m.attr(CTRL_ATTR_FAMILY_NAME, &cname);
    let replies = sock.request(m).await?;
    let reply = replies.first().ok_or_else(|| io::Error::other(format!("no reply resolving {name}")))?;
    let mut fam = Family { id: 0, groups: HashMap::new() };
    for (ty, d) in attrs(reply.payload.get(4..).unwrap_or_default()) {
        match ty {
            CTRL_ATTR_FAMILY_ID => fam.id = get_u16(d).unwrap_or(0),
            CTRL_ATTR_MCAST_GROUPS => {
                for (_, grp) in attrs(d) {
                    let (mut gname, mut gid) = (String::new(), None);
                    for (t, v) in attrs(grp) {
                        match t {
                            CTRL_ATTR_MCAST_GRP_NAME => gname = get_str(v),
                            CTRL_ATTR_MCAST_GRP_ID => gid = get_u32(v),
                            _ => {}
                        }
                    }
                    if let Some(id) = gid {
                        fam.groups.insert(gname, id);
                    }
                }
            }
            _ => {}
        }
    }
    if fam.id == 0 {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("generic netlink family {name} not found")));
    }
    Ok(fam)
}

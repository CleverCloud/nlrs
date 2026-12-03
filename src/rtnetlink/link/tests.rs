// SPDX-License-Identifier: MIT
use super::{
    AddLinkMsgBuilder, GetAllLinkMsgBuilder, GetLinkInput, GetLinkMsgBuilder, LinkAttribute,
    LinkDetails, LinkInfo, SetUpLinkMsgBuilder,
    devices_flags::{IFF_LOOPBACK, IFF_LOWER_UP, IFF_RUNNING, IFF_UP},
    link_types::{ARPHRD_ETHER, ARPHRD_LOOPBACK},
    master::{SetMasterInput, SetMasterMsgBuilder},
    mtu::{SetMtuInput, SetMtuMsgBuilder},
    name::{SetNameInput, SetNameMsgBuilder},
    netns::{SetNetnsInput, SetNetnsMsgBuilder},
};
use crate::{
    ResponseError,
    netlink::{
        msg::NlMsgHeaderParseError,
        socket::{NlSocket, NlSocketType},
    },
    rtnetlink::addr::{AddAddressMsgBuilder, AddressInput, GetAllAddressMsgBuilder, address_flags},
    socket::{NetlinkSocket, RequestBuilder},
};

const ENODEV: i32 = 19;

fn link_info(link: &LinkDetails) -> Option<&LinkInfo> {
    link.attributes
        .iter()
        .find_map(|attribute| match attribute {
            LinkAttribute::LinkInfo(link_info) => Some(link_info),
            _ => None,
        })
}

/// every network namespace has a loopback link, readable without privileges
#[test]
fn loopback_link_type_and_flags_from_the_kernel() {
    // a port the kernel picks: the process id may already be taken by a socket another test
    // bound with `bind_autopid`, since the kernel tries the process id first
    let mut socket = NlSocket::open(NlSocketType::NETLINK_ROUTE).unwrap();
    socket.bind_autopid().unwrap();
    let mut socket = NetlinkSocket::vectored_from_socket(socket);

    let req: GetAllLinkMsgBuilder<_> = socket.message_builder(());
    let links = req.call().unwrap();
    let lo = links
        .iter()
        .find(|link| link.name == "lo")
        .expect("dump should list lo");
    assert_eq!(lo.link_type, ARPHRD_LOOPBACK);
    assert_ne!(lo.flags & IFF_LOOPBACK, 0, "flags {:#x}", lo.flags);

    let req: GetLinkMsgBuilder<_> = socket.message_builder(GetLinkInput::Name("lo".into()));
    let lo = req.call().unwrap();
    assert_eq!(lo.link_type, ARPHRD_LOOPBACK);
    assert_ne!(lo.flags & IFF_LOOPBACK, 0, "flags {:#x}", lo.flags);
}

/// Runs the link and address messages against the kernel. Needs a disposable network namespace
/// and the `nlrs-move` named namespace, for instance:
///
/// ```sh
/// unshare -rnm --propagation private sh -c 'mount -t tmpfs none /run &&
///   mkdir /run/netns && ip netns add nlrs-move &&
///   cargo test link_and_address_messages_against_the_kernel -- --ignored'
/// ```
#[test]
#[ignore = "needs a disposable network namespace and the nlrs-move named namespace"]
fn link_and_address_messages_against_the_kernel() {
    let mut socket = NetlinkSocket::new_vectored(NlSocketType::NETLINK_ROUTE).unwrap();

    for (name, kind) in [("nlrs-br0", "bridge"), ("nlrs-a", "veth")] {
        let req: AddLinkMsgBuilder<_> = socket.message_builder((name.into(), kind.into()));
        req.call().unwrap();
    }

    // get by name, and the link kind
    let req: GetLinkMsgBuilder<_> = socket.message_builder(GetLinkInput::Name("nlrs-br0".into()));
    let bridge = req.call().unwrap();
    assert_eq!(bridge.name, "nlrs-br0");
    assert_eq!(bridge.link_type, ARPHRD_ETHER);
    assert_eq!(bridge.flags & IFF_UP, 0, "flags {:#x}", bridge.flags);
    assert_eq!(
        link_info(&bridge).and_then(|i| i.kind.as_deref()),
        Some("bridge")
    );

    let req: GetLinkMsgBuilder<_> = socket.message_builder(GetLinkInput::Name("nlrs-a".into()));
    let veth = req.call().unwrap();
    assert_eq!(
        link_info(&veth).and_then(|i| i.kind.as_deref()),
        Some("veth")
    );

    // master, mtu, then get by index
    let req: SetMasterMsgBuilder<_> = socket.message_builder(SetMasterInput {
        interface_index: veth.index,
        master_index: bridge.index,
    });
    req.call().unwrap();
    let req: SetMtuMsgBuilder<_> = socket.message_builder(SetMtuInput {
        interface_index: veth.index,
        mtu: 1400,
    });
    req.call().unwrap();

    let req: GetLinkMsgBuilder<_> = socket.message_builder(GetLinkInput::Index(veth.index));
    let veth = req.call().unwrap();
    assert_eq!(veth.name, "nlrs-a");
    assert!(
        veth.attributes
            .iter()
            .any(|a| matches!(a, LinkAttribute::Master(m) if *m as i32 == bridge.index)),
        "{:?}",
        veth.attributes
    );
    assert!(
        veth.attributes
            .iter()
            .any(|a| matches!(a, LinkAttribute::Mtu(1400)))
    );
    assert_eq!(
        link_info(&veth).and_then(|i| i.slave_kind.as_deref()),
        Some("bridge")
    );

    // rename
    let req: SetNameMsgBuilder<_> = socket.message_builder(SetNameInput {
        interface_index: veth.index,
        if_name: "nlrs-b".into(),
    });
    req.call().unwrap();
    let req: GetLinkMsgBuilder<_> = socket.message_builder(GetLinkInput::Name("nlrs-b".into()));
    assert_eq!(req.call().unwrap().index, veth.index);
    let req: GetLinkMsgBuilder<_> = socket.message_builder(GetLinkInput::Name("nlrs-a".into()));
    assert!(matches!(
        req.call(),
        Err(ResponseError::HeaderParse(NlMsgHeaderParseError::Netlink(
            ENODEV,
            _
        )))
    ));

    // a loopback set up is running with its carrier on
    let req: GetLinkMsgBuilder<_> = socket.message_builder(GetLinkInput::Name("lo".into()));
    let lo = req.call().unwrap();
    let req: SetUpLinkMsgBuilder<_> = socket.message_builder(lo.index);
    req.call().unwrap();
    let req: GetLinkMsgBuilder<_> = socket.message_builder(GetLinkInput::Index(lo.index));
    let lo = req.call().unwrap();
    let up = IFF_UP | IFF_LOOPBACK | IFF_RUNNING | IFF_LOWER_UP;
    assert_eq!(lo.flags & up, up, "flags {:#x}", lo.flags);

    // address with a validated prefix length, then its flags and scope
    let mut req: AddAddressMsgBuilder<_> = socket.message_builder(AddressInput::new(
        std::net::IpAddr::from([192, 0, 2, 1]),
        bridge.index as u32,
    ));
    req.set_mask(24).unwrap();
    req.call().unwrap();
    let req: GetAllAddressMsgBuilder<_> = socket.message_builder(());
    let addresses = req.call().unwrap();
    let address = addresses
        .iter()
        .find(|a| a.ip_address == std::net::IpAddr::from([192, 0, 2, 1]))
        .expect("address added");
    assert_ne!(address.flags & address_flags::IFA_F_PERMANENT, 0);
    assert_eq!(
        address.scope,
        crate::rtnetlink::route::route_scopes::RT_SCOPE_UNIVERSE
    );

    // move to another network namespace
    let netns = crate::netns::open_netns_file("nlrs-move").unwrap();
    let req: SetNetnsMsgBuilder<_> = socket.message_builder(SetNetnsInput {
        interface_index: veth.index,
        netns_fd: &netns,
    });
    req.call().unwrap();
    let req: GetLinkMsgBuilder<_> = socket.message_builder(GetLinkInput::Index(veth.index));
    assert!(matches!(
        req.call(),
        Err(ResponseError::HeaderParse(NlMsgHeaderParseError::Netlink(
            ENODEV,
            _
        )))
    ));
}

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
华为S9312交换机网络架构自动搭建工具
网络拓扑定义和数据模型
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any
from enum import Enum
from datetime import datetime


class DeviceRole(Enum):
    CORE = "core"
    ACCESS = "access"


class LinkType(Enum):
    CORE_INTERCONNECT = "core_interconnect"
    CORE_TO_ACCESS = "core_to_access"
    ACCESS_PEER = "access_peer"


class Bandwidth(Enum):
    BW_10G = "10G"
    BW_20G = "20G"
    BW_40G = "40G"


@dataclass
class InterfaceInfo:
    name: str
    description: str = ""
    mode: str = "trunk"
    allowed_vlans: List[int] = field(default_factory=list)
    native_vlan: Optional[int] = None
    is_l3: bool = False
    ip_address: str = ""
    subnet_mask: str = ""
    lacp_mode: str = "static"
    mlag_member: bool = False
    peer_link: bool = False


@dataclass
class EthTrunkInfo:
    trunk_id: int
    members: List[str]
    mode: str = "lacp-static"
    description: str = ""
    allowed_vlans: List[int] = field(default_factory=list)
    native_vlan: Optional[int] = None
    is_peer_link: bool = False
    is_magp: bool = False


@dataclass
class MLAGConfig:
    domain_id: int
    priority: int
    peer_address: str
    local_address: str
    peer_link_trunk: int
    keepalive_vlan: int = 4094
    keepalive_ip_local: str = ""
    keepalive_ip_peer: str = ""
    system_mac: str = ""


@dataclass
class VLANInfo:
    vlan_id: int
    name: str = ""
    description: str = ""
    ip_address: str = ""
    subnet_mask: str = ""
    is_management: bool = False


@dataclass
class SwitchDevice:
    hostname: str
    role: DeviceRole
    management_ip: str
    username: str = "admin"
    password: str = "admin@123"
    enable_password: str = ""
    
    interfaces: Dict[str, InterfaceInfo] = field(default_factory=dict)
    eth_trunks: Dict[int, EthTrunkInfo] = field(default_factory=dict)
    mlag_config: Optional[MLAGConfig] = None
    vlans: List[VLANInfo] = field(default_factory=list)
    
    loopback0_ip: str = ""
    loopback0_mask: str = "255.255.255.255"
    system_mac: str = ""
    
    def add_interface(self, name: str, **kwargs) -> InterfaceInfo:
        intf = InterfaceInfo(name=name, **kwargs)
        self.interfaces[name] = intf
        return intf
    
    def add_eth_trunk(self, trunk_id: int, members: List[str], **kwargs) -> EthTrunkInfo:
        trunk = EthTrunkInfo(trunk_id=trunk_id, members=members, **kwargs)
        self.eth_trunks[trunk_id] = trunk
        return trunk
    
    def add_vlan(self, vlan_id: int, **kwargs) -> VLANInfo:
        vlan = VLANInfo(vlan_id=vlan_id, **kwargs)
        self.vlans.append(vlan)
        return vlan


@dataclass
class NetworkLink:
    from_device: str
    from_interfaces: List[str]
    to_device: str
    to_interfaces: List[str]
    link_type: LinkType
    bandwidth: Bandwidth
    eth_trunk_id: Optional[int] = None
    description: str = ""


@dataclass
class NetworkTopology:
    name: str = "S9312_Network"
    created_at: datetime = field(default_factory=datetime.now)
    
    devices: Dict[str, SwitchDevice] = field(default_factory=dict)
    links: List[NetworkLink] = field(default_factory=list)
    
    vlan_start: int = 10
    vlan_end: int = 200
    management_vlan: int = 1
    mlag_keepalive_vlan: int = 4094
    
    def add_device(self, hostname: str, role: DeviceRole, 
                   management_ip: str, **kwargs) -> SwitchDevice:
        device = SwitchDevice(
            hostname=hostname,
            role=role,
            management_ip=management_ip,
            **kwargs
        )
        self.devices[hostname] = device
        return device
    
    def add_link(self, from_device: str, from_interfaces: List[str],
                 to_device: str, to_interfaces: List[str],
                 link_type: LinkType, bandwidth: Bandwidth,
                 eth_trunk_id: Optional[int] = None,
                 description: str = "") -> NetworkLink:
        link = NetworkLink(
            from_device=from_device,
            from_interfaces=from_interfaces,
            to_device=to_device,
            to_interfaces=to_interfaces,
            link_type=link_type,
            bandwidth=bandwidth,
            eth_trunk_id=eth_trunk_id,
            description=description
        )
        self.links.append(link)
        return link
    
    def get_core_devices(self) -> List[SwitchDevice]:
        return [d for d in self.devices.values() if d.role == DeviceRole.CORE]
    
    def get_access_devices(self) -> List[SwitchDevice]:
        return [d for d in self.devices.values() if d.role == DeviceRole.ACCESS]
    
    def get_device_links(self, hostname: str) -> List[NetworkLink]:
        return [l for l in self.links 
                if l.from_device == hostname or l.to_device == hostname]


def create_standard_topology() -> NetworkTopology:
    """
    创建标准拓扑: 2台核心 + 6台接入
    - 核心互联: 40G Eth-Trunk
    - 核心到接入: 20G Eth-Trunk (双上联)
    - 接入两两互联: 10G Eth-Trunk (M-LAG Peer-Link)
    """
    topology = NetworkTopology(name="8-S9312-MLAG-Topology")
    
    core1 = topology.add_device(
        hostname="Core-1",
        role=DeviceRole.CORE,
        management_ip="192.168.1.1",
        loopback0_ip="10.0.0.1"
    )
    
    core2 = topology.add_device(
        hostname="Core-2",
        role=DeviceRole.CORE,
        management_ip="192.168.1.2",
        loopback0_ip="10.0.0.2"
    )
    
    access_devices = []
    for i in range(1, 7):
        access = topology.add_device(
            hostname=f"Access-{i}",
            role=DeviceRole.ACCESS,
            management_ip=f"192.168.1.{10+i}",
            loopback0_ip=f"10.0.0.{10+i}"
        )
        access_devices.append(access)
    
    topology.add_link(
        from_device="Core-1",
        from_interfaces=["10GE1/0/1", "10GE1/0/2"],
        to_device="Core-2",
        to_interfaces=["10GE1/0/1", "10GE1/0/2"],
        link_type=LinkType.CORE_INTERCONNECT,
        bandwidth=Bandwidth.BW_40G,
        eth_trunk_id=1,
        description="Core-Interconnect-40G"
    )
    
    access_index = 1
    for access in access_devices:
        trunk_id_to_core1 = access_index
        trunk_id_to_core2 = access_index
        
        topology.add_link(
            from_device="Core-1",
            from_interfaces=[f"10GE1/0/{3 + (access_index-1)*2}", 
                           f"10GE1/0/{4 + (access_index-1)*2}"],
            to_device=access.hostname,
            to_interfaces=["10GE1/0/1", "10GE1/0/2"],
            link_type=LinkType.CORE_TO_ACCESS,
            bandwidth=Bandwidth.BW_20G,
            eth_trunk_id=10 + access_index,
            description=f"Core1-to-{access.hostname}"
        )
        
        topology.add_link(
            from_device="Core-2",
            from_interfaces=[f"10GE1/0/{3 + (access_index-1)*2}", 
                           f"10GE1/0/{4 + (access_index-1)*2}"],
            to_device=access.hostname,
            to_interfaces=["10GE2/0/1", "10GE2/0/2"],
            link_type=LinkType.CORE_TO_ACCESS,
            bandwidth=Bandwidth.BW_20G,
            eth_trunk_id=10 + access_index,
            description=f"Core2-to-{access.hostname}"
        )
        
        access_index += 1
    
    mlag_pairs = [
        ("Access-1", "Access-2"),
        ("Access-3", "Access-4"),
        ("Access-5", "Access-6")
    ]
    
    for pair in mlag_pairs:
        topology.add_link(
            from_device=pair[0],
            from_interfaces=["10GE1/0/3", "10GE1/0/4"],
            to_device=pair[1],
            to_interfaces=["10GE1/0/3", "10GE1/0/4"],
            link_type=LinkType.ACCESS_PEER,
            bandwidth=Bandwidth.BW_10G,
            eth_trunk_id=1,
            description=f"MLAG-Peer-Link-{pair[0]}-{pair[1]}"
        )
    
    return topology

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
华为S9312交换机配置生成器
生成核心交换机和接入交换机的完整配置
"""

from typing import List, Dict, Optional
from datetime import datetime
from network_topology import (
    SwitchDevice, NetworkTopology, NetworkLink,
    DeviceRole, LinkType, Bandwidth,
    InterfaceInfo, EthTrunkInfo, MLAGConfig
)


class ConfigGenerator:
    """华为S9312交换机配置生成器"""
    
    def __init__(self, topology: NetworkTopology):
        self.topology = topology
        self._timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    def generate_all_configs(self) -> Dict[str, str]:
        """生成所有设备的配置"""
        configs = {}
        for hostname, device in self.topology.devices.items():
            if device.role == DeviceRole.CORE:
                configs[hostname] = self._generate_core_config(device)
            else:
                configs[hostname] = self._generate_access_config(device)
        return configs
    
    def _generate_header(self, device: SwitchDevice) -> str:
        """生成配置文件头部"""
        header = f"""!
! Huawei S9312 Switch Configuration
! Hostname: {device.hostname}
! Generated: {self._timestamp}
! Role: {device.role.value.upper()}
!
"""
        return header
    
    def _generate_basic_config(self, device: SwitchDevice) -> str:
        """生成基础配置"""
        config = f"""
sysname {device.hostname}

header shell information "
Welcome to {device.hostname}
Unauthorized access prohibited
"

clock timezone BJ add 08:00:00

lldp enable
"""
        
        if device.loopback0_ip:
            config += f"""
interface LoopBack0
 description Management-Loopback
 ip address {device.loopback0_ip} {device.loopback0_mask}
"""
        
        return config
    
    def _generate_vlan_config(self, device: SwitchDevice) -> str:
        """生成VLAN配置"""
        config = "\n! VLAN Configuration\n"
        
        for vlan in device.vlans:
            config += f"\nvlan batch {vlan.vlan_id}"
            if vlan.name:
                config += f"\nvlan {vlan.vlan_id}"
                config += f"\n description {vlan.name}"
        
        if device.mlag_config:
            mlag_vlan = device.mlag_config.keepalive_vlan
            config += f"\nvlan batch {mlag_vlan}"
            config += f"\nvlan {mlag_vlan}"
            config += "\n description MLAG-Keepalive-VLAN"
        
        return config
    
    def _generate_eth_trunk_config(self, device: SwitchDevice) -> str:
        """生成Eth-Trunk配置"""
        config = "\n! Eth-Trunk Configuration\n"
        
        for trunk_id, trunk in device.eth_trunks.items():
            config += f"\ninterface Eth-Trunk{trunk_id}"
            
            if trunk.description:
                config += f"\n description {trunk.description}"
            
            config += f"\n mode {trunk.mode}"
            
            if trunk.is_peer_link:
                config += "\n mode lacp-static"
                config += "\n peer-link"
            
            if trunk.is_magp:
                pass
            
            if trunk.allowed_vlans:
                vlan_list = " ".join(map(str, trunk.allowed_vlans))
                config += f"\n port link-type trunk"
                config += f"\n port trunk allow-pass vlan {vlan_list}"
                config += "\n ! 禁止VLAN1通过Trunk (undo默认允许VLAN1的行为)"
                config += "\n undo port trunk allow-pass vlan 1"
                if trunk.native_vlan:
                    config += f"\n port trunk pvid vlan {trunk.native_vlan}"
            
            config += "\n undo shutdown"
        
        return config
    
    def _generate_interface_config(self, device: SwitchDevice) -> str:
        """生成物理接口配置"""
        config = "\n! Physical Interface Configuration\n"
        
        for intf_name, intf in device.interfaces.items():
            config += f"\ninterface {intf_name}"
            
            if intf.description:
                config += f"\n description {intf.description}"
            
            if intf.is_l3 and intf.ip_address:
                config += f"\n undo portswitch"
                config += f"\n ip address {intf.ip_address} {intf.subnet_mask}"
            else:
                if intf.mode == "trunk":
                    config += "\n port link-type trunk"
                    if intf.allowed_vlans:
                        vlan_list = " ".join(map(str, intf.allowed_vlans))
                        config += f"\n port trunk allow-pass vlan {vlan_list}"
                    config += "\n ! 禁止VLAN1通过Trunk (undo默认允许VLAN1的行为)"
                    config += "\n undo port trunk allow-pass vlan 1"
                    if intf.native_vlan:
                        config += f"\n port trunk pvid vlan {intf.native_vlan}"
                elif intf.mode == "access":
                    config += "\n port link-type access"
                    if intf.native_vlan:
                        config += f"\n port default vlan {intf.native_vlan}"
                    else:
                        config += "\n ! 禁止端口默认属于VLAN1 (undo默认行为)"
                        config += "\n undo port default vlan"
            
            if intf.mlag_member:
                config += "\n m-lag 1"
            
            config += "\n undo shutdown"
        
        return config
    
    def _generate_mlag_config(self, device: SwitchDevice) -> str:
        """生成M-LAG配置"""
        if not device.mlag_config:
            return ""
        
        mlag = device.mlag_config
        config = "\n! M-LAG Configuration\n"
        
        config += f"\ndfs-group {mlag.domain_id}"
        config += f"\n priority {mlag.priority}"
        
        if mlag.system_mac:
            config += f"\n system-mac {mlag.system_mac}"
        
        config += f"\n peer-link {mlag.peer_link_trunk}"
        
        if mlag.keepalive_ip_local and mlag.keepalive_ip_peer:
            config += f"\n keepalive ip {mlag.keepalive_ip_peer} vpn-instance _public_"
        
        config += "\n quit"
        
        return config
    
    def _generate_stp_config(self, device: SwitchDevice) -> str:
        """生成STP配置 - 默认禁用STP"""
        config = "\n! STP Configuration (Disabled by default)\n"
        
        config += "\n! 全局禁用STP (undo默认启用的STP)"
        config += "\nundo stp enable"
        
        config += "\n! 禁用所有接口的STP (如有需要可单独启用)"
        config += "\nstp disable"
        
        return config
    
    def _generate_management_config(self, device: SwitchDevice) -> str:
        """生成管理配置"""
        config = "\n! Management Configuration\n"
        
        config += f"""
aaa
 local-user admin password irreversible-cipher Admin@123
 local-user admin privilege level 15
 local-user admin service-type ssh telnet
 quit

user-interface con 0
 authentication-mode aaa
 quit

user-interface vty 0 4
 authentication-mode aaa
 protocol inbound ssh telnet
 quit

stelnet server enable
ssh user admin
ssh user admin authentication-type password
ssh user admin service-type stelnet
ssh authorization-type default aaa
"""
        
        return config
    
    def _generate_routing_config(self, device: SwitchDevice) -> str:
        """生成路由配置"""
        config = "\n! Routing Configuration\n"
        
        if device.role == DeviceRole.CORE:
            config += """
ospf 1 router-id 10.0.0.1
 area 0
  network 10.0.0.0 0.255.255.255
 quit
"""
        
        return config
    
    def _generate_core_config(self, device: SwitchDevice) -> str:
        """生成核心交换机配置"""
        config = self._generate_header(device)
        config += self._generate_basic_config(device)
        config += self._generate_vlan_config(device)
        config += self._generate_eth_trunk_config(device)
        config += self._generate_interface_config(device)
        config += self._generate_stp_config(device)
        config += self._generate_management_config(device)
        config += self._generate_routing_config(device)
        
        config += "\n! Save Configuration\n"
        config += "\nsave"
        
        return config
    
    def _generate_access_config(self, device: SwitchDevice) -> str:
        """生成接入交换机配置"""
        config = self._generate_header(device)
        config += self._generate_basic_config(device)
        config += self._generate_vlan_config(device)
        config += self._generate_eth_trunk_config(device)
        config += self._generate_interface_config(device)
        config += self._generate_mlag_config(device)
        config += self._generate_stp_config(device)
        config += self._generate_management_config(device)
        
        config += "\n! Save Configuration\n"
        config += "\nsave"
        
        return config
    
    def generate_config_for_deployment(self, device: SwitchDevice) -> List[str]:
        """生成用于部署的命令列表"""
        config_str = ""
        if device.role == DeviceRole.CORE:
            config_str = self._generate_core_config(device)
        else:
            config_str = self._generate_access_config(device)
        
        commands = []
        for line in config_str.split("\n"):
            stripped = line.strip()
            if stripped and not stripped.startswith("!") and not stripped.startswith("#"):
                commands.append(stripped)
        
        return commands

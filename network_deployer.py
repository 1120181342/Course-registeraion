#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
华为S9312交换机网络架构自动搭建工具
主程序入口

功能说明:
- 自动配置8台S9312交换机 (2核心 + 6接入)
- 核心交换机互联链路: 40G Eth-Trunk
- 核心到接入链路: 20G Eth-Trunk (双上联)
- 接入交换机两两互联: 10G M-LAG Peer-Link
- 支持M-LAG冗余配置
"""

import sys
import os
import json
import argparse
from datetime import datetime
from typing import Dict, List, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from network_topology import (
    NetworkTopology, SwitchDevice, NetworkLink,
    DeviceRole, LinkType, Bandwidth,
    create_standard_topology
)
from config_generator import ConfigGenerator
from device_deployer import BatchDeployer, DeploymentStatus


class NetworkArchitect:
    """网络架构设计师"""
    
    def __init__(self, config_file: Optional[str] = None):
        self.config_file = config_file
        self.topology: Optional[NetworkTopology] = None
        self.config_generator: Optional[ConfigGenerator] = None
        self.generated_configs: Dict[str, str] = {}
        self.deployment_commands: Dict[str, List[str]] = {}
    
    def load_topology(self) -> NetworkTopology:
        """加载拓扑配置"""
        if self.config_file and os.path.exists(self.config_file):
            print(f"[加载] 从配置文件加载拓扑: {self.config_file}")
            self.topology = self._load_from_config_file()
        else:
            print("[加载] 使用标准拓扑模板 (2核心 + 6接入)")
            self.topology = create_standard_topology()
        
        self._configure_mlag()
        self._generate_vlans()
        self._configure_interfaces()
        
        self.config_generator = ConfigGenerator(self.topology)
        return self.topology
    
    def _load_from_config_file(self) -> NetworkTopology:
        """从JSON配置文件加载拓扑"""
        with open(self.config_file, 'r', encoding='utf-8') as f:
            config = json.load(f)
        
        topology = NetworkTopology(
            name=config.get('name', 'Custom-Topology')
        )
        
        for device_cfg in config.get('devices', []):
            role = DeviceRole.CORE if device_cfg['role'] == 'core' else DeviceRole.ACCESS
            device = topology.add_device(
                hostname=device_cfg['hostname'],
                role=role,
                management_ip=device_cfg['management_ip'],
                username=device_cfg.get('username', 'admin'),
                password=device_cfg.get('password', 'admin@123')
            )
            
            if 'loopback0_ip' in device_cfg:
                device.loopback0_ip = device_cfg['loopback0_ip']
        
        for link_cfg in config.get('links', []):
            link_type_map = {
                'core_interconnect': LinkType.CORE_INTERCONNECT,
                'core_to_access': LinkType.CORE_TO_ACCESS,
                'access_peer': LinkType.ACCESS_PEER
            }
            bandwidth_map = {
                '10G': Bandwidth.BW_10G,
                '20G': Bandwidth.BW_20G,
                '40G': Bandwidth.BW_40G
            }
            
            topology.add_link(
                from_device=link_cfg['from_device'],
                from_interfaces=link_cfg['from_interfaces'],
                to_device=link_cfg['to_device'],
                to_interfaces=link_cfg['to_interfaces'],
                link_type=link_type_map.get(link_cfg['link_type'], LinkType.ACCESS_PEER),
                bandwidth=bandwidth_map.get(link_cfg['bandwidth'], Bandwidth.BW_10G),
                eth_trunk_id=link_cfg.get('eth_trunk_id'),
                description=link_cfg.get('description', '')
            )
        
        return topology
    
    def _configure_mlag(self):
        """配置M-LAG参数"""
        if not self.topology:
            return
        
        access_devices = self.topology.get_access_devices()
        mlag_pairs = [
            (access_devices[0], access_devices[1]),
            (access_devices[2], access_devices[3]),
            (access_devices[4], access_devices[5])
        ]
        
        domain_id_base = 10
        for i, (dev1, dev2) in enumerate(mlag_pairs):
            domain_id = domain_id_base + i
            
            dev1.mlag_config = {
                'domain_id': domain_id,
                'priority': 100,
                'peer_address': dev2.management_ip,
                'local_address': dev1.management_ip,
                'peer_link_trunk': 1,
                'keepalive_vlan': 4094,
                'keepalive_ip_local': f'169.254.{i+1}.1',
                'keepalive_ip_peer': f'169.254.{i+1}.2',
                'system_mac': f'0000-0000-{domain_id:04x}'
            }
            
            dev2.mlag_config = {
                'domain_id': domain_id,
                'priority': 200,
                'peer_address': dev1.management_ip,
                'local_address': dev2.management_ip,
                'peer_link_trunk': 1,
                'keepalive_vlan': 4094,
                'keepalive_ip_local': f'169.254.{i+1}.2',
                'keepalive_ip_peer': f'169.254.{i+1}.1',
                'system_mac': f'0000-0000-{domain_id:04x}'
            }
    
    def _generate_vlans(self):
        """生成VLAN配置"""
        if not self.topology:
            return
        
        vlan_start = self.topology.vlan_start
        vlan_end = self.topology.vlan_end
        
        for device in self.topology.devices.values():
            for vlan_id in range(vlan_start, vlan_end + 1, 10):
                device.add_vlan(
                    vlan_id=vlan_id,
                    name=f"VLAN-{vlan_id}",
                    description=f"Business VLAN {vlan_id}"
                )
    
    def _configure_interfaces(self):
        """配置接口和Eth-Trunk"""
        if not self.topology:
            return
        
        for link in self.topology.links:
            dev1 = self.topology.devices.get(link.from_device)
            dev2 = self.topology.devices.get(link.to_device)
            
            if not dev1 or not dev2:
                continue
            
            all_vlans = list(range(self.topology.vlan_start, self.topology.vlan_end + 1, 10))
            
            if link.eth_trunk_id:
                trunk1 = dev1.add_eth_trunk(
                    trunk_id=link.eth_trunk_id,
                    members=link.from_interfaces,
                    description=link.description,
                    allowed_vlans=all_vlans,
                    is_peer_link=(link.link_type == LinkType.ACCESS_PEER)
                )
                
                trunk2 = dev2.add_eth_trunk(
                    trunk_id=link.eth_trunk_id,
                    members=link.to_interfaces,
                    description=f"To-{link.from_device}",
                    allowed_vlans=all_vlans,
                    is_peer_link=(link.link_type == LinkType.ACCESS_PEER)
                )
            
            for intf_name in link.from_interfaces:
                dev1.add_interface(
                    name=intf_name,
                    description=f"To-{link.to_device}-{intf_name}",
                    mode="trunk",
                    allowed_vlans=all_vlans,
                    mlag_member=(link.link_type == LinkType.CORE_TO_ACCESS and 
                                dev1.role == DeviceRole.ACCESS)
                )
            
            for intf_name in link.to_interfaces:
                dev2.add_interface(
                    name=intf_name,
                    description=f"To-{link.from_device}-{intf_name}",
                    mode="trunk",
                    allowed_vlans=all_vlans,
                    mlag_member=(link.link_type == LinkType.CORE_TO_ACCESS and 
                                dev2.role == DeviceRole.ACCESS)
                )
    
    def generate_configs(self) -> Dict[str, str]:
        """生成所有设备配置"""
        if not self.config_generator or not self.topology:
            raise ValueError("拓扑未加载，请先调用 load_topology()")
        
        print("\n[生成] 正在生成设备配置...")
        self.generated_configs = self.config_generator.generate_all_configs()
        
        for hostname in self.topology.devices.keys():
            device = self.topology.devices[hostname]
            self.deployment_commands[hostname] = self.config_generator.generate_config_for_deployment(device)
        
        print(f"[生成] 已生成 {len(self.generated_configs)} 台设备的配置")
        return self.generated_configs
    
    def save_configs(self, output_dir: str):
        """保存配置到文件"""
        if not self.generated_configs:
            print("[警告] 没有可保存的配置")
            return
        
        os.makedirs(output_dir, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        for hostname, config in self.generated_configs.items():
            filename = os.path.join(output_dir, f"{hostname}_{timestamp}.cfg")
            with open(filename, 'w', encoding='utf-8') as f:
                f.write(config)
            print(f"[保存] {hostname} -> {filename}")
    
    def deploy(self, max_workers: int = 2) -> bool:
        """部署配置到设备"""
        if not self.topology or not self.deployment_commands:
            print("[错误] 请先生成配置")
            return False
        
        print("\n" + "=" * 60)
        print("部署配置到设备")
        print("=" * 60)
        
        deployer = BatchDeployer(self.topology, self.deployment_commands)
        results = deployer.deploy_all(max_workers=max_workers)
        
        success_count = sum(1 for r in results.values() 
                           if r.status == DeploymentStatus.SUCCESS)
        
        return success_count == len(results)
    
    def print_topology_summary(self):
        """打印拓扑摘要"""
        if not self.topology:
            return
        
        print("\n" + "=" * 60)
        print("网络拓扑摘要")
        print("=" * 60)
        
        core_devices = self.topology.get_core_devices()
        access_devices = self.topology.get_access_devices()
        
        print(f"\n【核心交换机】({len(core_devices)}台)")
        for dev in core_devices:
            print(f"  - {dev.hostname}: {dev.management_ip}")
        
        print(f"\n【接入交换机】({len(access_devices)}台)")
        for dev in access_devices:
            print(f"  - {dev.hostname}: {dev.management_ip}")
        
        print(f"\n【链路配置】")
        for link in self.topology.links:
            bw_str = link.bandwidth.value
            type_str = {
                LinkType.CORE_INTERCONNECT: "核心互联",
                LinkType.CORE_TO_ACCESS: "核心-接入",
                LinkType.ACCESS_PEER: "接入互联(M-LAG)"
            }.get(link.link_type, link.link_type.value)
            
            trunk_info = f" (Eth-Trunk{link.eth_trunk_id})" if link.eth_trunk_id else ""
            print(f"  - {link.from_device} <-> {link.to_device}")
            print(f"    带宽: {bw_str}, 类型: {type_str}{trunk_info}")
        
        print(f"\n【VLAN范围】")
        print(f"  业务VLAN: {self.topology.vlan_start} - {self.topology.vlan_end}")
        print(f"  管理VLAN: {self.topology.management_vlan}")
        print(f"  M-LAG保活VLAN: {self.topology.mlag_keepalive_vlan}")
        
        print("\n" + "=" * 60)


def main():
    """主函数"""
    parser = argparse.ArgumentParser(
        description='华为S9312交换机网络架构自动搭建工具',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  # 仅生成配置并保存到文件
  python network_deployer.py --generate --output ./configs
  
  # 生成并部署配置
  python network_deployer.py --generate --deploy
  
  # 使用自定义配置文件
  python network_deployer.py --config my_topology.json --generate
  
  # 仅查看拓扑摘要
  python network_deployer.py --summary
        """
    )
    
    parser.add_argument('--config', '-c', type=str, help='自定义拓扑配置文件(JSON格式)')
    parser.add_argument('--generate', '-g', action='store_true', help='生成设备配置')
    parser.add_argument('--deploy', '-d', action='store_true', help='部署配置到设备')
    parser.add_argument('--output', '-o', type=str, default='./configs', help='配置输出目录')
    parser.add_argument('--summary', '-s', action='store_true', help='显示拓扑摘要')
    parser.add_argument('--workers', '-w', type=int, default=2, help='并发部署数量')
    
    args = parser.parse_args()
    
    print("=" * 60)
    print("华为S9312交换机网络架构自动搭建工具")
    print("=" * 60)
    print(f"开始时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    
    architect = NetworkArchitect(config_file=args.config)
    
    try:
        architect.load_topology()
        
        if args.summary or not (args.generate or args.deploy):
            architect.print_topology_summary()
        
        if args.generate:
            architect.generate_configs()
            architect.save_configs(args.output)
        
        if args.deploy:
            if not args.generate:
                architect.generate_configs()
            success = architect.deploy(max_workers=args.workers)
            if success:
                print("\n✓ 所有设备部署成功!")
            else:
                print("\n✗ 部分设备部署失败，请检查日志")
        
        print(f"\n完成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        
    except Exception as e:
        print(f"\n错误: {str(e)}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()

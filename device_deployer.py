#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
华为S9312交换机配置部署模块
通过SSH连接设备并推送配置
"""

import sys
import os
import time
import threading
import re
from typing import List, Dict, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from concurrent.futures import ThreadPoolExecutor, as_completed
import socket

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    import paramiko
    PARAMIKO_AVAILABLE = True
except ImportError:
    PARAMIKO_AVAILABLE = False

from network_topology import SwitchDevice, NetworkTopology


class DeploymentStatus(Enum):
    PENDING = "pending"
    CONNECTING = "connecting"
    DEPLOYING = "deploying"
    SUCCESS = "success"
    FAILED = "failed"
    TIMEOUT = "timeout"
    AUTH_FAILED = "auth_failed"


@dataclass
class DeploymentResult:
    hostname: str
    status: DeploymentStatus
    start_time: datetime = None
    end_time: datetime = None
    executed_commands: int = 0
    failed_commands: List[str] = field(default_factory=list)
    error_message: str = ""
    raw_output: str = ""
    
    @property
    def duration(self) -> float:
        if self.start_time and self.end_time:
            return (self.end_time - self.start_time).total_seconds()
        return 0.0


class SSHConnection:
    """SSH连接管理类"""
    
    MAX_COMMAND_TIMEOUT = 60
    DEFAULT_TIMEOUT = 30
    
    def __init__(self, host: str, username: str, password: str, 
                 port: int = 22, timeout: int = 30):
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.timeout = min(timeout, self.MAX_COMMAND_TIMEOUT)
        self.ssh_client = None
        self.shell = None
        self._lock = threading.Lock()
    
    def connect(self) -> bool:
        """建立SSH连接"""
        if not PARAMIKO_AVAILABLE:
            raise ImportError("paramiko库未安装，请运行: pip install paramiko")
        
        try:
            self.ssh_client = paramiko.SSHClient()
            self.ssh_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            self.ssh_client.connect(
                hostname=self.host,
                port=self.port,
                username=self.username,
                password=self.password,
                timeout=self.timeout,
                look_for_keys=False,
                allow_agent=False,
                banner_timeout=30
            )
            self.shell = self.ssh_client.invoke_shell()
            self.shell.settimeout(self.timeout)
            time.sleep(0.5)
            
            self._send_command("screen-length 0 temporary")
            time.sleep(0.3)
            self._send_command("system-view")
            time.sleep(0.3)
            
            return True
        except paramiko.AuthenticationException:
            raise ConnectionError(f"认证失败: {self.host}")
        except paramiko.SSHException as e:
            raise ConnectionError(f"SSH连接错误: {self.host}, 错误: {str(e)}")
        except socket.timeout:
            raise ConnectionError(f"连接超时: {self.host}")
        except Exception as e:
            raise ConnectionError(f"连接失败: {self.host}, 错误: {str(e)}")
    
    def _send_command(self, command: str) -> str:
        """发送命令并获取输出"""
        if not self.shell:
            raise ConnectionError("SSH连接未建立")
        
        with self._lock:
            self.shell.send(command + "\n")
            time.sleep(0.3)
            
            output = ""
            while True:
                try:
                    if self.shell.recv_ready():
                        chunk = self.shell.recv(65535).decode("utf-8", errors="ignore")
                        output += chunk
                        if not chunk or len(chunk) < 65535:
                            time.sleep(0.2)
                            if not self.shell.recv_ready():
                                break
                    else:
                        time.sleep(0.1)
                except socket.timeout:
                    break
            
            return output
    
    def execute_command(self, command: str, timeout: int = 30) -> str:
        """执行单个命令"""
        if not self.shell:
            raise ConnectionError("SSH连接未建立")
        
        effective_timeout = min(timeout, self.MAX_COMMAND_TIMEOUT)
        original_timeout = self.shell.gettimeout()
        self.shell.settimeout(effective_timeout)
        
        try:
            output = self._send_command(command)
            return output
        finally:
            self.shell.settimeout(original_timeout)
    
    def disconnect(self):
        """断开连接"""
        if self.shell:
            try:
                self.shell.close()
            except:
                pass
        if self.ssh_client:
            try:
                self.ssh_client.close()
            except:
                pass
        self.shell = None
        self.ssh_client = None
    
    def __enter__(self):
        self.connect()
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        self.disconnect()


class DeviceDeployer:
    """设备配置部署器"""
    
    COMMAND_DELAY = 0.5
    MAX_RETRIES = 3
    
    def __init__(self, device: SwitchDevice, commands: List[str]):
        self.device = device
        self.commands = commands
        self.ssh = None
        self._result = DeploymentResult(
            hostname=device.hostname,
            status=DeploymentStatus.PENDING
        )
    
    def deploy(self) -> DeploymentResult:
        """执行部署"""
        self._result.start_time = datetime.now()
        self._result.status = DeploymentStatus.CONNECTING
        
        print(f"\n[部署] 开始部署设备: {self.device.hostname} ({self.device.management_ip})")
        
        try:
            self.ssh = SSHConnection(
                host=self.device.management_ip,
                username=self.device.username,
                password=self.device.password,
                port=22
            )
            
            print(f"  正在建立SSH连接...")
            self.ssh.connect()
            print(f"  SSH连接已建立")
            
            self._result.status = DeploymentStatus.DEPLOYING
            self._execute_commands()
            
            self._result.status = DeploymentStatus.SUCCESS
            print(f"  部署完成: {self.device.hostname}")
            
        except ConnectionError as e:
            if "认证失败" in str(e):
                self._result.status = DeploymentStatus.AUTH_FAILED
            elif "超时" in str(e):
                self._result.status = DeploymentStatus.TIMEOUT
            else:
                self._result.status = DeploymentStatus.FAILED
            self._result.error_message = str(e)
            print(f"  部署失败: {str(e)}")
            
        except Exception as e:
            self._result.status = DeploymentStatus.FAILED
            self._result.error_message = str(e)
            print(f"  部署异常: {str(e)}")
        
        finally:
            if self.ssh:
                self.ssh.disconnect()
            
            self._result.end_time = datetime.now()
            print(f"  耗时: {self._result.duration:.2f}秒")
        
        return self._result
    
    def _execute_commands(self):
        """执行配置命令"""
        total = len(self.commands)
        
        for i, cmd in enumerate(self.commands, 1):
            if not cmd or cmd.strip() == "":
                continue
            
            print(f"  [{i}/{total}] 执行: {cmd[:60]}...")
            
            try:
                output = self.ssh.execute_command(cmd, timeout=30)
                self._result.raw_output += output + "\n"
                self._result.executed_commands += 1
                
                if self._check_for_errors(output):
                    self._result.failed_commands.append(cmd)
                    print(f"    ⚠ 警告: 命令执行可能有问题")
                
                time.sleep(self.COMMAND_DELAY)
                
            except Exception as e:
                self._result.failed_commands.append(cmd)
                print(f"    ✗ 错误: {str(e)}")
    
    def _check_for_errors(self, output: str) -> bool:
        """检查输出中是否有错误"""
        error_patterns = [
            r"Error:",
            r"error:",
            r"\%",
            r"Invalid",
            r"invalid",
            r"Ambiguous",
            r"ambiguous",
            r"Failed",
            r"failed",
        ]
        
        for pattern in error_patterns:
            if re.search(pattern, output):
                return True
        return False


class BatchDeployer:
    """批量部署器"""
    
    def __init__(self, topology: NetworkTopology, configs: Dict[str, List[str]]):
        self.topology = topology
        self.configs = configs
        self.results: Dict[str, DeploymentResult] = {}
    
    def deploy_all(self, max_workers: int = 2) -> Dict[str, DeploymentResult]:
        """批量部署所有设备"""
        print("=" * 60)
        print("批量部署开始")
        print("=" * 60)
        print(f"设备总数: {len(self.configs)}")
        print(f"并发数: {max_workers}")
        print(f"开始时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("=" * 60)
        
        deployment_tasks = []
        for hostname, commands in self.configs.items():
            device = self.topology.devices.get(hostname)
            if device:
                deployer = DeviceDeployer(device, commands)
                deployment_tasks.append((hostname, deployer))
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_hostname = {
                executor.submit(deployer.deploy): hostname
                for hostname, deployer in deployment_tasks
            }
            
            for future in as_completed(future_to_hostname):
                hostname = future_to_hostname[future]
                try:
                    result = future.result()
                    self.results[hostname] = result
                except Exception as e:
                    print(f"[{hostname}] 任务异常: {str(e)}")
        
        self._print_summary()
        return self.results
    
    def _print_summary(self):
        """打印部署摘要"""
        print("\n" + "=" * 60)
        print("部署摘要")
        print("=" * 60)
        
        success_count = sum(1 for r in self.results.values() 
                           if r.status == DeploymentStatus.SUCCESS)
        failed_count = len(self.results) - success_count
        
        for hostname, result in self.results.items():
            status_icon = {
                DeploymentStatus.SUCCESS: "✓",
                DeploymentStatus.FAILED: "✗",
                DeploymentStatus.TIMEOUT: "⏱",
                DeploymentStatus.AUTH_FAILED: "🔒",
                DeploymentStatus.PENDING: "…",
                DeploymentStatus.CONNECTING: "…",
                DeploymentStatus.DEPLOYING: "…",
            }.get(result.status, "?")
            
            print(f"  {status_icon} {hostname}: {result.status.value}")
            print(f"    执行命令数: {result.executed_commands}")
            if result.failed_commands:
                print(f"    失败命令数: {len(result.failed_commands)}")
            print(f"    耗时: {result.duration:.2f}秒")
            if result.error_message:
                print(f"    错误: {result.error_message}")
        
        print("\n" + "=" * 60)
        print(f"统计: 成功 {success_count}, 失败/异常 {failed_count}")
        print(f"完成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("=" * 60)
    
    def get_failed_devices(self) -> List[str]:
        """获取部署失败的设备列表"""
        return [h for h, r in self.results.items() 
                if r.status != DeploymentStatus.SUCCESS]

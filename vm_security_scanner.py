import sys
import os
import threading
import time
import random
import json
from enum import Enum
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import defaultdict


class SeverityLevel(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class SecurityRating(Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class Vulnerability:
    id: str
    name: str
    description: str
    severity: SeverityLevel
    category: str
    cvss_score: float
    remediation: str = ""


@dataclass
class VirtualMachine:
    vm_id: str
    name: str
    ip_address: str
    os_type: str
    os_version: str
    cpu_cores: int
    memory_gb: int
    status: str = "running"
    tags: List[str] = field(default_factory=list)


@dataclass
class ScanResult:
    vm_id: str
    vm_name: str
    scan_time: float
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    scan_status: str = "completed"
    error_message: str = ""

    @property
    def critical_count(self) -> int:
        return sum(1 for v in self.vulnerabilities if v.severity == SeverityLevel.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for v in self.vulnerabilities if v.severity == SeverityLevel.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for v in self.vulnerabilities if v.severity == SeverityLevel.MEDIUM)

    @property
    def low_count(self) -> int:
        return sum(1 for v in self.vulnerabilities if v.severity == SeverityLevel.LOW)

    @property
    def total_vulnerabilities(self) -> int:
        return len(self.vulnerabilities)

    @property
    def risk_score(self) -> float:
        score = 0.0
        for vuln in self.vulnerabilities:
            severity_weights = {
                SeverityLevel.CRITICAL: 10.0,
                SeverityLevel.HIGH: 7.0,
                SeverityLevel.MEDIUM: 4.0,
                SeverityLevel.LOW: 1.0,
                SeverityLevel.INFO: 0.1,
            }
            score += severity_weights.get(vuln.severity, 1.0)
        return score


@dataclass
class RatingResult:
    vm_id: str
    vm_name: str
    rating: SecurityRating
    risk_score: float
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    total_vulnerabilities: int
    scan_result: ScanResult

    def get_rating_description(self) -> str:
        descriptions = {
            SecurityRating.HIGH: "安全状态良好，漏洞数量很少或无高危漏洞",
            SecurityRating.MEDIUM: "存在一些安全隐患，建议及时修复",
            SecurityRating.LOW: "安全状态较差，存在较多高危漏洞，需要立即处理",
        }
        return descriptions.get(self.rating, "未知")

    def compare_with(self, other: 'RatingResult') -> Dict[str, Any]:
        if self.vm_id != other.vm_id:
            return {}
        
        rating_order = {SecurityRating.LOW: 0, SecurityRating.MEDIUM: 1, SecurityRating.HIGH: 2}
        
        self_vuln_ids = set()
        if self.scan_result:
            self_vuln_ids = set(v.id for v in self.scan_result.vulnerabilities)
        
        other_vuln_ids = set()
        if other.scan_result:
            other_vuln_ids = set(v.id for v in other.scan_result.vulnerabilities)
        
        new_vuln_ids = self_vuln_ids - other_vuln_ids
        fixed_vuln_ids = other_vuln_ids - self_vuln_ids
        
        self_rating_order = rating_order.get(self.rating, -1)
        other_rating_order = rating_order.get(other.rating, -1)
        
        return {
            "vm_id": self.vm_id,
            "vm_name": self.vm_name,
            "previous_rating": other.rating.value if other.rating else None,
            "current_rating": self.rating.value if self.rating else None,
            "previous_risk_score": other.risk_score,
            "current_risk_score": self.risk_score,
            "previous_vulnerability_count": other.total_vulnerabilities,
            "current_vulnerability_count": self.total_vulnerabilities,
            "risk_score_change": self.risk_score - other.risk_score,
            "vulnerability_count_change": self.total_vulnerabilities - other.total_vulnerabilities,
            "rating_changed": self.rating != other.rating,
            "is_improved": self_rating_order > other_rating_order,
            "is_worsened": self_rating_order < other_rating_order,
            "new_vulnerability_ids": list(new_vuln_ids),
            "fixed_vulnerability_ids": list(fixed_vuln_ids),
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "vm_id": self.vm_id,
            "vm_name": self.vm_name,
            "rating": self.rating.value,
            "risk_score": self.risk_score,
            "critical_count": self.critical_count,
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "low_count": self.low_count,
            "total_vulnerabilities": self.total_vulnerabilities,
            "vulnerability_ids": [v.id for v in self.scan_result.vulnerabilities] if self.scan_result else [],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any], vulnerability_db: Dict[str, List[Vulnerability]]) -> 'RatingResult':
        all_vulnerabilities = {}
        for category, vulns in vulnerability_db.items():
            for vuln in vulns:
                all_vulnerabilities[vuln.id] = vuln
        
        rating = SecurityRating(data["rating"])
        vulnerability_ids = data.get("vulnerability_ids", [])
        vulnerabilities = [all_vulnerabilities[vuln_id] for vuln_id in vulnerability_ids if vuln_id in all_vulnerabilities]
        
        scan_result = ScanResult(
            vm_id=data["vm_id"],
            vm_name=data["vm_name"],
            scan_time=0,
            vulnerabilities=vulnerabilities,
            scan_status="completed"
        )
        
        return cls(
            vm_id=data["vm_id"],
            vm_name=data["vm_name"],
            rating=rating,
            risk_score=data["risk_score"],
            critical_count=data["critical_count"],
            high_count=data["high_count"],
            medium_count=data["medium_count"],
            low_count=data["low_count"],
            total_vulnerabilities=data["total_vulnerabilities"],
            scan_result=scan_result
        )


VULNERABILITY_DATABASE = {
    "network": [
        Vulnerability(
            id="NET-001",
            name="SSH弱密码",
            description="SSH服务使用了弱密码或默认密码",
            severity=SeverityLevel.CRITICAL,
            category="network",
            cvss_score=9.8,
            remediation="使用强密码策略，禁用密码登录改用密钥认证"
        ),
        Vulnerability(
            id="NET-002",
            name="开放不必要的端口",
            description="系统开放了不必要的网络端口",
            severity=SeverityLevel.MEDIUM,
            category="network",
            cvss_score=5.3,
            remediation="关闭不必要的端口，使用防火墙限制访问"
        ),
        Vulnerability(
            id="NET-003",
            name="Telnet服务启用",
            description="系统启用了不安全的Telnet服务",
            severity=SeverityLevel.HIGH,
            category="network",
            cvss_score=7.5,
            remediation="禁用Telnet，改用SSH"
        ),
        Vulnerability(
            id="NET-004",
            name="FTP匿名登录启用",
            description="FTP服务允许匿名登录",
            severity=SeverityLevel.HIGH,
            category="network",
            cvss_score=7.3,
            remediation="禁用FTP匿名登录或限制匿名用户权限"
        ),
        Vulnerability(
            id="NET-005",
            name="DNS开放递归查询",
            description="DNS服务器开放了递归查询",
            severity=SeverityLevel.MEDIUM,
            category="network",
            cvss_score=5.0,
            remediation="限制DNS递归查询范围"
        ),
    ],
    "system": [
        Vulnerability(
            id="SYS-001",
            name="系统补丁缺失",
            description="系统存在未安装的安全补丁",
            severity=SeverityLevel.HIGH,
            category="system",
            cvss_score=7.8,
            remediation="及时安装系统安全补丁"
        ),
        Vulnerability(
            id="SYS-002",
            name="未授权的Sudo权限",
            description="普通用户拥有不必要的sudo权限",
            severity=SeverityLevel.CRITICAL,
            category="system",
            cvss_score=9.3,
            remediation="审查并限制sudo权限配置"
        ),
        Vulnerability(
            id="SYS-003",
            name="密码策略过弱",
            description="系统密码策略配置不符合安全要求",
            severity=SeverityLevel.HIGH,
            category="system",
            cvss_score=7.0,
            remediation="配置强密码策略，包括复杂度、过期时间等"
        ),
        Vulnerability(
            id="SYS-004",
            name="内核版本过旧",
            description="系统内核版本过旧，存在已知漏洞",
            severity=SeverityLevel.MEDIUM,
            category="system",
            cvss_score=5.5,
            remediation="升级内核到最新稳定版本"
        ),
        Vulnerability(
            id="SYS-005",
            name="不必要的服务运行",
            description="系统运行了不必要的服务",
            severity=SeverityLevel.LOW,
            category="system",
            cvss_score=3.5,
            remediation="禁用不必要的系统服务"
        ),
        Vulnerability(
            id="SYS-006",
            name="文件权限配置不当",
            description="关键系统文件权限配置不当",
            severity=SeverityLevel.HIGH,
            category="system",
            cvss_score=7.2,
            remediation="修复关键文件权限配置"
        ),
    ],
    "application": [
        Vulnerability(
            id="APP-001",
            name="Web应用SQL注入",
            description="Web应用存在SQL注入漏洞",
            severity=SeverityLevel.CRITICAL,
            category="application",
            cvss_score=9.8,
            remediation="使用参数化查询，输入验证，Web应用防火墙"
        ),
        Vulnerability(
            id="APP-002",
            name="XSS跨站脚本攻击",
            description="Web应用存在XSS漏洞",
            severity=SeverityLevel.HIGH,
            category="application",
            cvss_score=7.1,
            remediation="对用户输入进行编码和过滤，使用CSP策略"
        ),
        Vulnerability(
            id="APP-003",
            name="过时的软件版本",
            description="运行的软件版本过旧，存在已知漏洞",
            severity=SeverityLevel.HIGH,
            category="application",
            cvss_score=7.5,
            remediation="升级到软件的最新安全版本"
        ),
        Vulnerability(
            id="APP-004",
            name="默认凭证未修改",
            description="应用使用默认用户名密码",
            severity=SeverityLevel.CRITICAL,
            category="application",
            cvss_score=9.1,
            remediation="修改所有默认凭证，使用强密码"
        ),
        Vulnerability(
            id="APP-005",
            name="敏感信息泄露",
            description="错误信息或日志泄露敏感信息",
            severity=SeverityLevel.MEDIUM,
            category="application",
            cvss_score=5.3,
            remediation="配置自定义错误页面，审查日志内容"
        ),
        Vulnerability(
            id="APP-006",
            name="不安全的文件上传",
            description="应用允许上传不安全的文件类型",
            severity=SeverityLevel.HIGH,
            category="application",
            cvss_score=7.4,
            remediation="限制允许上传的文件类型，验证文件内容"
        ),
    ],
    "configuration": [
        Vulnerability(
            id="CFG-001",
            name="SSH root登录允许",
            description="SSH服务允许root用户直接登录",
            severity=SeverityLevel.HIGH,
            category="configuration",
            cvss_score=7.0,
            remediation="禁用SSH root登录，使用普通用户sudo"
        ),
        Vulnerability(
            id="CFG-002",
            name="密码空登录允许",
            description="系统允许空密码登录",
            severity=SeverityLevel.CRITICAL,
            category="configuration",
            cvss_score=9.8,
            remediation="禁用空密码登录"
        ),
        Vulnerability(
            id="CFG-003",
            name="防火墙未启用",
            description="系统防火墙未启用或配置不当",
            severity=SeverityLevel.HIGH,
            category="configuration",
            cvss_score=7.2,
            remediation="启用并正确配置防火墙规则"
        ),
        Vulnerability(
            id="CFG-004",
            name="SELinux/AppArmor禁用",
            description="强制访问控制模块被禁用",
            severity=SeverityLevel.MEDIUM,
            category="configuration",
            cvss_score=5.0,
            remediation="启用SELinux或AppArmor"
        ),
        Vulnerability(
            id="CFG-005",
            name="审计日志未配置",
            description="系统审计日志未正确配置",
            severity=SeverityLevel.LOW,
            category="configuration",
            cvss_score=3.1,
            remediation="配置系统审计日志"
        ),
        Vulnerability(
            id="CFG-006",
            name="NTP未同步",
            description="系统时间未通过NTP同步",
            severity=SeverityLevel.LOW,
            category="configuration",
            cvss_score=2.5,
            remediation="配置NTP时间同步"
        ),
    ],
    "database": [
        Vulnerability(
            id="DB-001",
            name="数据库弱密码",
            description="数据库账户使用弱密码",
            severity=SeverityLevel.CRITICAL,
            category="database",
            cvss_score=9.8,
            remediation="使用强密码，定期更换密码"
        ),
        Vulnerability(
            id="DB-002",
            name="数据库公开访问",
            description="数据库端口对外公开访问",
            severity=SeverityLevel.HIGH,
            category="database",
            cvss_score=7.5,
            remediation="限制数据库访问IP范围"
        ),
        Vulnerability(
            id="DB-003",
            name="数据库权限过大",
            description="数据库用户权限配置过大",
            severity=SeverityLevel.HIGH,
            category="database",
            cvss_score=7.2,
            remediation="遵循最小权限原则配置数据库权限"
        ),
        Vulnerability(
            id="DB-004",
            name="数据库审计未启用",
            description="数据库审计功能未启用",
            severity=SeverityLevel.MEDIUM,
            category="database",
            cvss_score=5.0,
            remediation="启用数据库审计功能"
        ),
    ],
}


class VulnerabilityScanner:
    def __init__(self, scan_delay_range: tuple = (0.01, 0.05)):
        self.scan_delay_range = scan_delay_range
        self._lock = threading.Lock()

    def _random_delay(self):
        delay = random.uniform(*self.scan_delay_range)
        time.sleep(delay)

    def scan_network(self, vm: VirtualMachine) -> List[Vulnerability]:
        self._random_delay()
        vulnerabilities = []
        
        if random.random() < 0.3:
            vulnerabilities.append(VULNERABILITY_DATABASE["network"][0])
        
        if random.random() < 0.25:
            vulnerabilities.append(VULNERABILITY_DATABASE["network"][1])
        
        if random.random() < 0.15:
            vulnerabilities.append(VULNERABILITY_DATABASE["network"][2])
        
        if random.random() < 0.1:
            vulnerabilities.append(VULNERABILITY_DATABASE["network"][3])
        
        if random.random() < 0.2:
            vulnerabilities.append(VULNERABILITY_DATABASE["network"][4])
        
        return vulnerabilities

    def scan_system(self, vm: VirtualMachine) -> List[Vulnerability]:
        self._random_delay()
        vulnerabilities = []
        
        if random.random() < 0.4:
            vulnerabilities.append(VULNERABILITY_DATABASE["system"][0])
        
        if random.random() < 0.1:
            vulnerabilities.append(VULNERABILITY_DATABASE["system"][1])
        
        if random.random() < 0.2:
            vulnerabilities.append(VULNERABILITY_DATABASE["system"][2])
        
        if random.random() < 0.3:
            vulnerabilities.append(VULNERABILITY_DATABASE["system"][3])
        
        if random.random() < 0.35:
            vulnerabilities.append(VULNERABILITY_DATABASE["system"][4])
        
        if random.random() < 0.15:
            vulnerabilities.append(VULNERABILITY_DATABASE["system"][5])
        
        return vulnerabilities

    def scan_application(self, vm: VirtualMachine) -> List[Vulnerability]:
        self._random_delay()
        vulnerabilities = []
        
        if "web" in vm.tags or random.random() < 0.2:
            if random.random() < 0.15:
                vulnerabilities.append(VULNERABILITY_DATABASE["application"][0])
            if random.random() < 0.25:
                vulnerabilities.append(VULNERABILITY_DATABASE["application"][1])
        
        if random.random() < 0.35:
            vulnerabilities.append(VULNERABILITY_DATABASE["application"][2])
        
        if random.random() < 0.1:
            vulnerabilities.append(VULNERABILITY_DATABASE["application"][3])
        
        if random.random() < 0.2:
            vulnerabilities.append(VULNERABILITY_DATABASE["application"][4])
        
        if "web" in vm.tags and random.random() < 0.15:
            vulnerabilities.append(VULNERABILITY_DATABASE["application"][5])
        
        return vulnerabilities

    def scan_configuration(self, vm: VirtualMachine) -> List[Vulnerability]:
        self._random_delay()
        vulnerabilities = []
        
        if random.random() < 0.2:
            vulnerabilities.append(VULNERABILITY_DATABASE["configuration"][0])
        
        if random.random() < 0.05:
            vulnerabilities.append(VULNERABILITY_DATABASE["configuration"][1])
        
        if random.random() < 0.25:
            vulnerabilities.append(VULNERABILITY_DATABASE["configuration"][2])
        
        if random.random() < 0.3:
            vulnerabilities.append(VULNERABILITY_DATABASE["configuration"][3])
        
        if random.random() < 0.4:
            vulnerabilities.append(VULNERABILITY_DATABASE["configuration"][4])
        
        if random.random() < 0.3:
            vulnerabilities.append(VULNERABILITY_DATABASE["configuration"][5])
        
        return vulnerabilities

    def scan_database(self, vm: VirtualMachine) -> List[Vulnerability]:
        self._random_delay()
        vulnerabilities = []
        
        if "database" in vm.tags:
            if random.random() < 0.3:
                vulnerabilities.append(VULNERABILITY_DATABASE["database"][0])
            if random.random() < 0.25:
                vulnerabilities.append(VULNERABILITY_DATABASE["database"][1])
            if random.random() < 0.2:
                vulnerabilities.append(VULNERABILITY_DATABASE["database"][2])
            if random.random() < 0.35:
                vulnerabilities.append(VULNERABILITY_DATABASE["database"][3])
        
        return vulnerabilities

    def scan_vm(self, vm: VirtualMachine) -> ScanResult:
        start_time = time.perf_counter()
        
        try:
            all_vulnerabilities = []
            
            all_vulnerabilities.extend(self.scan_network(vm))
            all_vulnerabilities.extend(self.scan_system(vm))
            all_vulnerabilities.extend(self.scan_application(vm))
            all_vulnerabilities.extend(self.scan_configuration(vm))
            all_vulnerabilities.extend(self.scan_database(vm))
            
            scan_time = time.perf_counter() - start_time
            
            return ScanResult(
                vm_id=vm.vm_id,
                vm_name=vm.name,
                scan_time=scan_time,
                vulnerabilities=all_vulnerabilities,
                scan_status="completed"
            )
            
        except Exception as e:
            scan_time = time.perf_counter() - start_time
            return ScanResult(
                vm_id=vm.vm_id,
                vm_name=vm.name,
                scan_time=scan_time,
                vulnerabilities=[],
                scan_status="failed",
                error_message=str(e)
            )


class SecurityRatingSystem:
    def __init__(self):
        self.rating_thresholds = {
            SecurityRating.HIGH: {
                "max_critical": 0,
                "max_high": 2,
                "max_total": 5,
                "max_risk_score": 15.0
            },
            SecurityRating.MEDIUM: {
                "max_critical": 1,
                "max_high": 5,
                "max_total": 15,
                "max_risk_score": 40.0
            },
        }

    def calculate_rating(self, scan_result: ScanResult) -> RatingResult:
        critical = scan_result.critical_count
        high = scan_result.high_count
        total = scan_result.total_vulnerabilities
        risk_score = scan_result.risk_score
        
        thresholds_high = self.rating_thresholds[SecurityRating.HIGH]
        thresholds_medium = self.rating_thresholds[SecurityRating.MEDIUM]
        
        if (critical <= thresholds_high["max_critical"] and
            high <= thresholds_high["max_high"] and
            total <= thresholds_high["max_total"] and
            risk_score <= thresholds_high["max_risk_score"]):
            rating = SecurityRating.HIGH
        elif (critical <= thresholds_medium["max_critical"] and
              high <= thresholds_medium["max_high"] and
              total <= thresholds_medium["max_total"] and
              risk_score <= thresholds_medium["max_risk_score"]):
            rating = SecurityRating.MEDIUM
        else:
            rating = SecurityRating.LOW
        
        return RatingResult(
            vm_id=scan_result.vm_id,
            vm_name=scan_result.vm_name,
            rating=rating,
            risk_score=risk_score,
            critical_count=critical,
            high_count=high,
            medium_count=scan_result.medium_count,
            low_count=scan_result.low_count,
            total_vulnerabilities=total,
            scan_result=scan_result
        )


class VMCloudPool:
    OS_TYPES = ["Ubuntu", "CentOS", "Debian", "Windows Server", "Red Hat", "SUSE"]
    OS_VERSIONS = {
        "Ubuntu": ["18.04", "20.04", "22.04"],
        "CentOS": ["7", "8", "9"],
        "Debian": ["10", "11", "12"],
        "Windows Server": ["2016", "2019", "2022"],
        "Red Hat": ["7", "8", "9"],
        "SUSE": ["12", "15"],
    }
    VM_TAGS = [
        ["web"], ["database"], ["application"], ["web", "database"],
        ["application", "database"], ["web", "application"], []
    ]

    def __init__(self, vm_count: int = 1000):
        self.vm_count = vm_count
        self.vms: List[VirtualMachine] = []
        self._generate_vms()

    def _generate_vms(self):
        random.seed(42)
        
        for i in range(self.vm_count):
            os_type = random.choice(self.OS_TYPES)
            os_version = random.choice(self.OS_VERSIONS[os_type])
            
            vm = VirtualMachine(
                vm_id=f"vm-{i:04d}",
                name=f"服务器-{i+1:04d}",
                ip_address=f"10.0.{(i // 256) % 256}.{i % 256}",
                os_type=os_type,
                os_version=os_version,
                cpu_cores=random.choice([2, 4, 8, 16]),
                memory_gb=random.choice([4, 8, 16, 32, 64]),
                status="running",
                tags=random.choice(self.VM_TAGS).copy()
            )
            self.vms.append(vm)

    def get_vm_by_id(self, vm_id: str) -> Optional[VirtualMachine]:
        for vm in self.vms:
            if vm.vm_id == vm_id:
                return vm
        return None


class HighPerformanceScanner:
    def __init__(self, max_workers: int = 50):
        self.max_workers = max_workers
        self.scanner = VulnerabilityScanner()
        self.rating_system = SecurityRatingSystem()
        self._results_lock = threading.Lock()
        self._progress_lock = threading.Lock()
        self._scanned_count = 0
        self._total_vms = 0

    def _scan_and_rate_single(self, vm: VirtualMachine) -> tuple:
        scan_result = self.scanner.scan_vm(vm)
        rating_result = self.rating_system.calculate_rating(scan_result)
        
        with self._progress_lock:
            self._scanned_count += 1
        
        return vm.vm_id, scan_result, rating_result

    def scan_all(self, vms: List[VirtualMachine], progress_callback=None) -> Dict[str, RatingResult]:
        self._total_vms = len(vms)
        self._scanned_count = 0
        
        results = {}
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_vm = {executor.submit(self._scan_and_rate_single, vm): vm for vm in vms}
            
            for future in as_completed(future_to_vm):
                try:
                    vm_id, scan_result, rating_result = future.result()
                    results[vm_id] = rating_result
                    
                    if progress_callback:
                        with self._progress_lock:
                            progress_callback(self._scanned_count, self._total_vms)
                            
                except Exception as e:
                    vm = future_to_vm[future]
                    print(f"扫描虚拟机 {vm.vm_id} 时出错: {e}")
        
        return results

    def get_statistics(self, results: Dict[str, RatingResult]) -> Dict[str, Any]:
        stats = {
            "total_vms": len(results),
            "ratings": {
                "high": 0,
                "medium": 0,
                "low": 0,
            },
            "total_vulnerabilities": 0,
            "critical_vulnerabilities": 0,
            "high_vulnerabilities": 0,
            "medium_vulnerabilities": 0,
            "low_vulnerabilities": 0,
            "average_risk_score": 0.0,
            "total_scan_time": 0.0,
            "average_scan_time": 0.0,
            "rating_distribution": {},
        }
        
        total_risk = 0.0
        
        for vm_id, rating in results.items():
            stats["ratings"][rating.rating.value] += 1
            
            stats["total_vulnerabilities"] += rating.total_vulnerabilities
            stats["critical_vulnerabilities"] += rating.critical_count
            stats["high_vulnerabilities"] += rating.high_count
            stats["medium_vulnerabilities"] += rating.medium_count
            stats["low_vulnerabilities"] += rating.low_count
            
            total_risk += rating.risk_score
            
            if rating.scan_result:
                stats["total_scan_time"] += rating.scan_result.scan_time
            
            rating_name = rating.rating.value
            if rating_name not in stats["rating_distribution"]:
                stats["rating_distribution"][rating_name] = []
            stats["rating_distribution"][rating_name].append(rating.vm_name)
        
        if results:
            stats["average_risk_score"] = total_risk / len(results)
            stats["average_scan_time"] = stats["total_scan_time"] / len(results)
        
        return stats

    def prioritize_vms(
        self, 
        vms: List[VirtualMachine], 
        previous_results: Optional[Dict[str, RatingResult]] = None,
        priority_order: Optional[List[SecurityRating]] = None
    ) -> List[VirtualMachine]:
        if priority_order is None:
            priority_order = [SecurityRating.LOW, SecurityRating.MEDIUM, SecurityRating.HIGH]
        
        rating_priority = {rating: i for i, rating in enumerate(priority_order)}
        
        def get_priority(vm: VirtualMachine) -> int:
            if previous_results and vm.vm_id in previous_results:
                rating = previous_results[vm.vm_id].rating
                return rating_priority.get(rating, len(priority_order))
            return len(priority_order)
        
        sorted_vms = sorted(vms, key=get_priority)
        
        return sorted_vms

    def scan_all_in_batches(
        self, 
        vms: List[VirtualMachine], 
        batch_size: int = 200,
        progress_callback=None,
        batch_callback=None,
        previous_results: Optional[Dict[str, RatingResult]] = None,
        use_priority: bool = True
    ) -> Dict[str, RatingResult]:
        if use_priority and previous_results:
            vms = self.prioritize_vms(vms, previous_results)
        
        total_vms = len(vms)
        total_batches = (total_vms + batch_size - 1) // batch_size
        
        all_results = {}
        
        for batch_idx in range(total_batches):
            start_idx = batch_idx * batch_size
            end_idx = min(start_idx + batch_size, total_vms)
            batch_vms = vms[start_idx:end_idx]
            
            if batch_callback:
                batch_callback(batch_idx + 1, total_batches, len(batch_vms))
            
            def batch_progress(current, total):
                overall_current = start_idx + current
                if progress_callback:
                    progress_callback(overall_current, total_vms)
            
            batch_results = self.scan_all(batch_vms, batch_progress)
            all_results.update(batch_results)
        
        return all_results

    def compare_with_history(
        self,
        current_results: Dict[str, RatingResult],
        previous_results: Dict[str, RatingResult],
        previous_timestamp: float,
        current_timestamp: Optional[float] = None
    ) -> Dict[str, Any]:
        if current_timestamp is None:
            current_timestamp = time.time()
        
        changed_vms = []
        improved_vms = []
        worsened_vms = []
        new_vms = []
        removed_vms = []
        
        all_vm_ids = set(current_results.keys()) | set(previous_results.keys())
        
        for vm_id in all_vm_ids:
            current = current_results.get(vm_id)
            previous = previous_results.get(vm_id)
            
            if current is None:
                removed_vms.append(vm_id)
                continue
            
            if previous is None:
                new_vms.append(vm_id)
                continue
            
            change = current.compare_with(previous)
            
            if change["rating_changed"] or change["new_vulnerability_ids"] or change["fixed_vulnerability_ids"]:
                changed_vms.append(change)
            
            if change["is_improved"]:
                improved_vms.append(change)
            
            if change["is_worsened"]:
                worsened_vms.append(change)
        
        return {
            "scan_timestamp": current_timestamp,
            "previous_scan_timestamp": previous_timestamp,
            "total_vms": len(current_results),
            "changed_vms": changed_vms,
            "improved_vms": improved_vms,
            "worsened_vms": worsened_vms,
            "new_vms": new_vms,
            "removed_vms": removed_vms,
            "changed_count": len(changed_vms),
            "improved_count": len(improved_vms),
            "worsened_count": len(worsened_vms),
            "new_count": len(new_vms),
            "removed_count": len(removed_vms),
        }

    def create_scan_history_dict(
        self, 
        results: Dict[str, RatingResult], 
        timestamp: Optional[float] = None
    ) -> Dict[str, Any]:
        if timestamp is None:
            timestamp = time.time()
        
        return {
            "timestamp": timestamp,
            "results": {
                vm_id: rating.to_dict()
                for vm_id, rating in results.items()
            }
        }

    @classmethod
    def restore_results_from_dict(
        cls, 
        history_dict: Dict[str, Any],
        vulnerability_db: Dict[str, List[Vulnerability]]
    ) -> Dict[str, RatingResult]:
        results = {}
        results_dict = history_dict.get("results", {})
        
        for vm_id, rating_data in results_dict.items():
            results[vm_id] = RatingResult.from_dict(rating_data, vulnerability_db)
        
        return results


def benchmark_scanner(vm_count: int = 1000, max_workers: int = 50) -> Dict[str, Any]:
    print(f"\n{'='*60}")
    print(f"虚拟机安全漏洞检测系统性能测试")
    print(f"{'='*60}")
    print(f"\n测试配置:")
    print(f"  - 虚拟机数量: {vm_count}")
    print(f"  - 并发线程数: {max_workers}")
    print(f"  - 检测漏洞类型: 网络、系统、应用、配置、数据库")
    
    print(f"\n{'='*60}")
    print("步骤1: 初始化云资源池...")
    start_time = time.perf_counter()
    cloud_pool = VMCloudPool(vm_count=vm_count)
    init_time = (time.perf_counter() - start_time) * 1000
    print(f"  ✓ 初始化完成，耗时: {init_time:.2f} ms")
    print(f"  ✓ 生成虚拟机数量: {len(cloud_pool.vms)}")
    
    print(f"\n{'='*60}")
    print("步骤2: 开始并发安全扫描...")
    scanner = HighPerformanceScanner(max_workers=max_workers)
    
    def progress_callback(current, total):
        if current % 100 == 0 or current == total:
            print(f"  扫描进度: {current}/{total} ({current/total*100:.1f}%)")
    
    start_time = time.perf_counter()
    results = scanner.scan_all(cloud_pool.vms, progress_callback)
    total_scan_time = time.perf_counter() - start_time
    
    print(f"\n{'='*60}")
    print("步骤3: 生成扫描统计报告...")
    stats = scanner.get_statistics(results)
    
    print(f"\n{'='*60}")
    print("扫描结果统计")
    print(f"{'='*60}")
    
    print(f"\n【性能指标】")
    print(f"  总扫描时间: {total_scan_time:.2f} 秒")
    print(f"  平均每台扫描时间: {total_scan_time/vm_count*1000:.2f} ms")
    print(f"  扫描速度: {vm_count/total_scan_time:.2f} 台/秒")
    
    print(f"\n【安全评级分布】")
    print(f"  高级别 (安全): {stats['ratings']['high']} 台 ({stats['ratings']['high']/vm_count*100:.1f}%)")
    print(f"  中级别 (一般): {stats['ratings']['medium']} 台 ({stats['ratings']['medium']/vm_count*100:.1f}%)")
    print(f"  低级别 (危险): {stats['ratings']['low']} 台 ({stats['ratings']['low']/vm_count*100:.1f}%)")
    
    print(f"\n【漏洞统计】")
    print(f"  总漏洞数: {stats['total_vulnerabilities']}")
    print(f"  严重漏洞: {stats['critical_vulnerabilities']}")
    print(f"  高危漏洞: {stats['high_vulnerabilities']}")
    print(f"  中危漏洞: {stats['medium_vulnerabilities']}")
    print(f"  低危漏洞: {stats['low_vulnerabilities']}")
    print(f"  平均风险分数: {stats['average_risk_score']:.2f}")
    
    print(f"\n{'='*60}")
    print("示例虚拟机详情")
    print(f"{'='*60}")
    
    sample_size = min(5, len(results))
    sample_results = list(results.values())[:sample_size]
    
    for i, rating in enumerate(sample_results, 1):
        print(f"\n【虚拟机 {i}】")
        print(f"  虚拟机ID: {rating.vm_id}")
        print(f"  虚拟机名称: {rating.vm_name}")
        print(f"  安全评级: {rating.rating.value.upper()}")
        print(f"  评级说明: {rating.get_rating_description()}")
        print(f"  风险分数: {rating.risk_score:.2f}")
        print(f"  漏洞统计:")
        print(f"    严重: {rating.critical_count}, 高危: {rating.high_count}")
        print(f"    中危: {rating.medium_count}, 低危: {rating.low_count}")
        print(f"    总计: {rating.total_vulnerabilities}")
        
        if rating.scan_result.vulnerabilities:
            print(f"  发现的漏洞 (前3个):")
            for j, vuln in enumerate(rating.scan_result.vulnerabilities[:3], 1):
                severity_symbol = {
                    SeverityLevel.CRITICAL: "🔴",
                    SeverityLevel.HIGH: "🟠",
                    SeverityLevel.MEDIUM: "🟡",
                    SeverityLevel.LOW: "🟢",
                    SeverityLevel.INFO: "🔵",
                }.get(vuln.severity, "⚪")
                print(f"    {j}. {severity_symbol} [{vuln.severity.value.upper()}] {vuln.name}")
    
    print(f"\n{'='*60}")
    print("性能验证结果")
    print(f"{'='*60}")
    
    performance_ok = total_scan_time < 60 and (total_scan_time / vm_count * 1000) < 100
    print(f"  总时间要求: < 60秒")
    print(f"  实际总时间: {total_scan_time:.2f}秒")
    print(f"  结果: {'✓ 通过' if total_scan_time < 60 else '✗ 未通过'}")
    
    print(f"\n  单台扫描时间要求: < 100ms")
    print(f"  实际单台时间: {total_scan_time/vm_count*1000:.2f}ms")
    print(f"  结果: {'✓ 通过' if (total_scan_time/vm_count*1000) < 100 else '✗ 未通过'}")
    
    print(f"\n  整体性能评估: {'✓ 性能优秀' if performance_ok else '⚠ 需优化'}")
    
    return {
        "total_time_seconds": total_scan_time,
        "avg_time_ms_per_vm": total_scan_time / vm_count * 1000,
        "vm_count": vm_count,
        "max_workers": max_workers,
        "stats": stats,
        "performance_ok": performance_ok,
    }


def benchmark_advanced_features(vm_count: int = 500, max_workers: int = 30) -> Dict[str, Any]:
    print(f"\n{'='*60}")
    print(f"高级功能演示：分批扫描 + 优先级排序 + 历史对比")
    print(f"{'='*60}")
    
    print(f"\n测试配置:")
    print(f"  - 虚拟机数量: {vm_count}")
    print(f"  - 并发线程数: {max_workers}")
    print(f"  - 分批大小: 200台/批")
    
    print(f"\n{'='*60}")
    print("步骤1: 初始化云资源池...")
    cloud_pool = VMCloudPool(vm_count=vm_count)
    print(f"  ✓ 生成虚拟机数量: {len(cloud_pool.vms)}")
    
    print(f"\n{'='*60}")
    print("步骤2: 第一次全量扫描（分批扫描）...")
    scanner = HighPerformanceScanner(max_workers=max_workers)
    
    def progress_callback(current, total):
        if current % 100 == 0 or current == total:
            print(f"  扫描进度: {current}/{total} ({current/total*100:.1f}%)")
    
    def batch_callback(batch_num, total_batches, batch_size):
        print(f"\n  开始第 {batch_num}/{total_batches} 批扫描 (本批 {batch_size} 台)")
    
    start_time = time.perf_counter()
    first_results = scanner.scan_all_in_batches(
        vms=cloud_pool.vms,
        batch_size=200,
        progress_callback=progress_callback,
        batch_callback=batch_callback,
        use_priority=False
    )
    first_scan_time = time.perf_counter() - start_time
    
    first_stats = scanner.get_statistics(first_results)
    first_timestamp = time.time()
    
    print(f"\n  第一次扫描完成!")
    print(f"  总时间: {first_scan_time:.2f} 秒")
    print(f"  安全评级分布:")
    print(f"    高级别: {first_stats['ratings']['high']} 台")
    print(f"    中级别: {first_stats['ratings']['medium']} 台")
    print(f"    低级别: {first_stats['ratings']['low']} 台")
    
    print(f"\n{'='*60}")
    print("步骤3: 第二次全量扫描（带优先级排序）...")
    print("  说明: 根据上次扫描结果，低级别虚拟机优先扫描")
    
    start_time = time.perf_counter()
    second_results = scanner.scan_all_in_batches(
        vms=cloud_pool.vms,
        batch_size=200,
        progress_callback=progress_callback,
        batch_callback=batch_callback,
        previous_results=first_results,
        use_priority=True
    )
    second_scan_time = time.perf_counter() - start_time
    
    second_stats = scanner.get_statistics(second_results)
    second_timestamp = time.time()
    
    print(f"\n  第二次扫描完成!")
    print(f"  总时间: {second_scan_time:.2f} 秒")
    
    print(f"\n{'='*60}")
    print("步骤4: 历史结果对比...")
    
    comparison_report = scanner.compare_with_history(
        current_results=second_results,
        previous_results=first_results,
        previous_timestamp=first_timestamp,
        current_timestamp=second_timestamp
    )
    
    print(f"\n【对比报告】")
    print(f"  总虚拟机数: {comparison_report['total_vms']}")
    print(f"  发生变化的虚拟机: {comparison_report['changed_count']} 台")
    print(f"  安全评级提升: {comparison_report['improved_count']} 台")
    print(f"  安全评级下降: {comparison_report['worsened_count']} 台")
    print(f"  新增虚拟机: {comparison_report['new_count']} 台")
    print(f"  移除虚拟机: {comparison_report['removed_count']} 台")
    
    if comparison_report['changed_vms']:
        print(f"\n【变化详情示例】")
        sample_changes = comparison_report['changed_vms'][:3]
        for i, change in enumerate(sample_changes, 1):
            print(f"\n  虚拟机 {i}: {change['vm_name']} ({change['vm_id']})")
            if change['previous_rating'] and change['current_rating']:
                print(f"    评级变化: {change['previous_rating'].upper()} → {change['current_rating'].upper()}")
            print(f"    风险分数变化: {change['previous_risk_score']:.1f} → {change['current_risk_score']:.1f}")
            print(f"    漏洞数量变化: {change['previous_vulnerability_count']} → {change['current_vulnerability_count']}")
            if change['new_vulnerability_ids']:
                print(f"    新增漏洞: {len(change['new_vulnerability_ids'])} 个")
                for vuln_id in change['new_vulnerability_ids'][:2]:
                    vuln = None
                    for category, vulns in VULNERABILITY_DATABASE.items():
                        for v in vulns:
                            if v.id == vuln_id:
                                vuln = v
                                break
                        if vuln:
                            break
                    if vuln:
                        print(f"      - [{vuln.severity.value.upper()}] {vuln.name}")
            if change['fixed_vulnerability_ids']:
                print(f"    已修复漏洞: {len(change['fixed_vulnerability_ids'])} 个")
                for vuln_id in change['fixed_vulnerability_ids'][:2]:
                    vuln = None
                    for category, vulns in VULNERABILITY_DATABASE.items():
                        for v in vulns:
                            if v.id == vuln_id:
                                vuln = v
                                break
                        if vuln:
                            break
                    if vuln:
                        print(f"      - [{vuln.severity.value.upper()}] {vuln.name}")
    
    print(f"\n{'='*60}")
    print("步骤5: 保存扫描历史...")
    
    first_history_dict = scanner.create_scan_history_dict(first_results, first_timestamp)
    second_history_dict = scanner.create_scan_history_dict(second_results, second_timestamp)
    
    print(f"  ✓ 第一次扫描历史已序列化为字典")
    print(f"    时间戳: {first_history_dict['timestamp']}")
    print(f"    包含虚拟机: {len(first_history_dict['results'])} 台")
    
    print(f"\n  ✓ 从字典恢复扫描历史示例:")
    restored_results = HighPerformanceScanner.restore_results_from_dict(
        first_history_dict,
        VULNERABILITY_DATABASE
    )
    print(f"    恢复虚拟机数量: {len(restored_results)} 台")
    
    print(f"\n{'='*60}")
    print("高级功能演示完成")
    print(f"{'='*60}")
    
    print(f"\n【使用建议】")
    print("-" * 60)
    print("1. 分批扫描适用场景:")
    print("   - 虚拟机数量超过1000台时")
    print("   - 需要控制并发压力时")
    print("   - 需要中间状态保存时")
    print("")
    print("2. 优先级排序适用场景:")
    print("   - 有历史扫描数据时")
    print("   - 需要优先关注高风险虚拟机时")
    print("   - 扫描时间有限，需要优先处理关键虚拟机时")
    print("")
    print("3. 历史对比适用场景:")
    print("   - 定期安全审计时")
    print("   - 漏洞修复验证时")
    print("   - 生成安全趋势报告时")
    print("")
    print("【API使用示例】")
    print("-" * 60)
    print("1. 分批扫描:")
    print("   results = scanner.scan_all_in_batches(vms, batch_size=200)")
    print("")
    print("2. 优先级排序:")
    print("   prioritized_vms = scanner.prioritize_vms(vms, previous_results)")
    print("")
    print("3. 历史对比:")
    print("   report = scanner.compare_with_history(current, previous, prev_timestamp)")
    print("   print(report['improved_count'])  # 评级提升的虚拟机数")
    print("")
    print("4. 序列化/反序列化:")
    print("   history_dict = scanner.create_scan_history_dict(results)")
    print("   restored = HighPerformanceScanner.restore_results_from_dict(history_dict, VULNERABILITY_DATABASE)")
    print("")
    print("【重要提醒】")
    print("-" * 60)
    print("所有扫描仍然是全量扫描，每次扫描都会:")
    print("  ✓ 对每台虚拟机执行完整的5大类漏洞检测")
    print("  ✓ 不依赖任何缓存或增量结果")
    print("  ✓ 反映虚拟机当前的真实安全状态")
    print("")
    print("分批和优先级只是执行策略的优化，不改变全量扫描的本质!")
    
    return {
        "first_scan_time": first_scan_time,
        "second_scan_time": second_scan_time,
        "first_stats": first_stats,
        "second_stats": second_stats,
        "comparison_report": comparison_report,
    }


if __name__ == "__main__":
    import sys
    
    if len(sys.argv) > 1 and sys.argv[1] == "advanced":
        benchmark_advanced_features(vm_count=500, max_workers=30)
    else:
        benchmark_scanner(vm_count=1000, max_workers=50)

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
华为NE40E-X16 路由器深度巡检程序
版本: 1.0
功能: 穷尽所有设备支持的巡检项，5分钟内完成，发送邮件回执
"""

import sys
import os
import time
import threading
import json
import re
from datetime import datetime
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any
from enum import Enum
from concurrent.futures import ThreadPoolExecutor, as_completed
import socket

try:
    import paramiko
    PARAMIKO_AVAILABLE = True
except ImportError:
    PARAMIKO_AVAILABLE = False

try:
    import smtplib
    from email.mime.text import MIMEText
    from email.mime.multipart import MIMEMultipart
    from email.mime.application import MIMEApplication
    from email.utils import formataddr, formatdate
    from email.header import Header
    SMTP_AVAILABLE = True
except ImportError:
    SMTP_AVAILABLE = False


class HealthStatus(Enum):
    NORMAL = "正常"
    WARNING = "警告"
    CRITICAL = "严重"
    UNKNOWN = "未知"


@dataclass
class InspectionItem:
    MAX_TIMEOUT = 60
    
    name: str
    command: str
    category: str
    description: str
    expected_status: str = ""
    timeout: int = 30
    
    def __post_init__(self):
        if self.timeout > self.MAX_TIMEOUT:
            self.timeout = self.MAX_TIMEOUT


@dataclass
class InspectionResult:
    item_name: str
    command: str
    category: str
    raw_output: str
    status: HealthStatus
    summary: str
    details: Dict[str, Any] = field(default_factory=dict)
    execution_time: float = 0.0
    error_message: str = ""


@dataclass
class DeviceInfo:
    hostname: str = ""
    model: str = ""
    serial_number: str = ""
    software_version: str = ""
    uptime: str = ""
    ip_address: str = ""


@dataclass
class InspectionReport:
    device_info: DeviceInfo
    inspection_time: datetime
    total_items: int = 0
    passed_items: int = 0
    warning_items: int = 0
    critical_items: int = 0
    results: List[InspectionResult] = field(default_factory=list)
    total_execution_time: float = 0.0
    
    @property
    def overall_status(self) -> HealthStatus:
        if self.critical_items > 0:
            return HealthStatus.CRITICAL
        elif self.warning_items > 0:
            return HealthStatus.WARNING
        elif self.passed_items == self.total_items and self.total_items > 0:
            return HealthStatus.NORMAL
        return HealthStatus.UNKNOWN


@dataclass
class CategorySummary:
    category: str
    category_name: str
    total_items: int
    passed_items: int
    warning_items: int
    critical_items: int
    unknown_items: int
    category_status: HealthStatus
    critical_items_list: List[str] = field(default_factory=list)
    warning_items_list: List[str] = field(default_factory=list)


@dataclass
class DeviceHealthSummary:
    overall_score: float
    overall_status: HealthStatus
    category_summaries: List[CategorySummary]
    critical_issues: List[str]
    warning_issues: List[str]
    recommendations: List[str]
    risk_factors: List[str]
    positive_aspects: List[str]
    maintenance_tips: List[str]


class DeviceStatusAnalyzer:
    CATEGORY_WEIGHTS = {
        "system_basic": 5,
        "resource_usage": 10,
        "interface": 8,
        "routing": 7,
        "protocol_ospf": 7,
        "protocol_bgp": 7,
        "protocol_isis": 7,
        "l2_network": 6,
        "security": 9,
        "logs_alarms": 8,
        "configuration": 6,
        "diagnostic": 5,
        "mpls_vpn": 6,
        "qos": 5,
    }
    
    CATEGORY_NAMES = {
        "system_basic": "系统基础信息",
        "resource_usage": "资源使用情况",
        "interface": "接口状态",
        "routing": "路由表",
        "protocol_ospf": "OSPF协议",
        "protocol_bgp": "BGP协议",
        "protocol_isis": "IS-IS协议",
        "l2_network": "二层网络",
        "security": "安全配置",
        "logs_alarms": "日志告警",
        "configuration": "配置信息",
        "diagnostic": "诊断信息",
        "mpls_vpn": "MPLS/VPN",
        "qos": "QoS信息",
    }
    
    @classmethod
    def analyze_report(cls, report: InspectionReport) -> DeviceHealthSummary:
        results_by_category = {}
        for result in report.results:
            if result.category not in results_by_category:
                results_by_category[result.category] = []
            results_by_category[result.category].append(result)
        
        category_summaries = []
        all_critical = []
        all_warning = []
        
        for category, results in results_by_category.items():
            cat_name = cls.CATEGORY_NAMES.get(category, category)
            
            passed = sum(1 for r in results if r.status == HealthStatus.NORMAL)
            warning = sum(1 for r in results if r.status == HealthStatus.WARNING)
            critical = sum(1 for r in results if r.status == HealthStatus.CRITICAL)
            unknown = sum(1 for r in results if r.status == HealthStatus.UNKNOWN)
            
            if critical > 0:
                cat_status = HealthStatus.CRITICAL
            elif warning > 0:
                cat_status = HealthStatus.WARNING
            elif passed == len(results) and passed > 0:
                cat_status = HealthStatus.NORMAL
            else:
                cat_status = HealthStatus.UNKNOWN
            
            critical_list = [f"[{r.item_name}] {r.summary}" for r in results if r.status == HealthStatus.CRITICAL]
            warning_list = [f"[{r.item_name}] {r.summary}" for r in results if r.status == HealthStatus.WARNING]
            
            all_critical.extend(critical_list)
            all_warning.extend(warning_list)
            
            category_summaries.append(CategorySummary(
                category=category,
                category_name=cat_name,
                total_items=len(results),
                passed_items=passed,
                warning_items=warning,
                critical_items=critical,
                unknown_items=unknown,
                category_status=cat_status,
                critical_items_list=critical_list,
                warning_items_list=warning_list
            ))
        
        overall_score = cls._calculate_health_score(report, category_summaries)
        
        recommendations = cls._generate_recommendations(report, all_critical, all_warning, category_summaries)
        risk_factors = cls._identify_risk_factors(report, all_critical, all_warning)
        positive_aspects = cls._identify_positive_aspects(report, category_summaries)
        maintenance_tips = cls._generate_maintenance_tips(report)
        
        return DeviceHealthSummary(
            overall_score=overall_score,
            overall_status=report.overall_status,
            category_summaries=category_summaries,
            critical_issues=all_critical,
            warning_issues=all_warning,
            recommendations=recommendations,
            risk_factors=risk_factors,
            positive_aspects=positive_aspects,
            maintenance_tips=maintenance_tips
        )
    
    @classmethod
    def _calculate_health_score(cls, report: InspectionReport, 
                                 category_summaries: List[CategorySummary]) -> float:
        if report.total_items == 0:
            return 0.0
        
        total_weight = 0
        weighted_score = 0
        
        for summary in category_summaries:
            weight = cls.CATEGORY_WEIGHTS.get(summary.category, 5)
            total_weight += weight
            
            if summary.category_status == HealthStatus.NORMAL:
                cat_score = 100.0
            elif summary.category_status == HealthStatus.WARNING:
                cat_score = 60.0
            elif summary.category_status == HealthStatus.CRITICAL:
                cat_score = 20.0
            else:
                cat_score = 50.0
            
            if summary.total_items > 0:
                pass_rate = summary.passed_items / summary.total_items
                cat_score = cat_score * 0.6 + pass_rate * 100 * 0.4
            
            weighted_score += cat_score * weight
        
        if total_weight > 0:
            final_score = weighted_score / total_weight
        else:
            pass_rate = report.passed_items / report.total_items if report.total_items > 0 else 0
            final_score = pass_rate * 100
        
        return round(final_score, 2)
    
    @classmethod
    def _generate_recommendations(cls, report: InspectionReport,
                                   critical_issues: List[str],
                                   warning_issues: List[str],
                                   category_summaries: List[CategorySummary]) -> List[str]:
        recommendations = []
        
        for summary in category_summaries:
            if summary.category_status == HealthStatus.CRITICAL:
                recommendations.append(
                    f"🔴 【紧急】{summary.category_name}存在严重问题，建议立即检查。"
                    f"异常项: {summary.critical_items}/{summary.total_items}"
                )
                
                for issue in summary.critical_items_list:
                    recommendations.append(f"   - {issue}")
        
        for summary in category_summaries:
            if summary.category_status == HealthStatus.WARNING:
                recommendations.append(
                    f"🟡 【警告】{summary.category_name}存在潜在问题，建议尽快排查。"
                    f"警告项: {summary.warning_items}/{summary.total_items}"
                )
                
                for issue in summary.warning_items_list[:3]:
                    recommendations.append(f"   - {issue}")
        
        for result in report.results:
            if result.item_name == "CPU利用率" and result.status in [HealthStatus.WARNING, HealthStatus.CRITICAL]:
                recommendations.append(
                    "💡 建议: CPU利用率过高，建议检查是否存在环路、广播风暴或异常进程。"
                )
            
            if result.item_name == "内存利用率" and result.status in [HealthStatus.WARNING, HealthStatus.CRITICAL]:
                recommendations.append(
                    "💡 建议: 内存利用率过高，建议检查路由条目数量、BGP邻居数量等是否异常增长。"
                )
            
            if "告警" in result.item_name and result.status in [HealthStatus.WARNING, HealthStatus.CRITICAL]:
                recommendations.append(
                    "💡 建议: 设备存在告警信息，请详细查看日志缓存和告警缓存，分析问题根源。"
                )
        
        if not recommendations:
            recommendations.append("✅ 设备运行状态良好，未发现需要立即处理的问题。")
        
        return recommendations
    
    @classmethod
    def _identify_risk_factors(cls, report: InspectionReport,
                                critical_issues: List[str],
                                warning_issues: List[str]) -> List[str]:
        risk_factors = []
        
        if critical_issues:
            risk_factors.append(f"存在 {len(critical_issues)} 个严重问题，可能影响设备正常运行")
        
        if warning_issues:
            risk_factors.append(f"存在 {len(warning_issues)} 个警告问题，可能存在潜在隐患")
        
        for result in report.results:
            if result.item_name == "CPU利用率":
                details = result.details
                if details.get("current", 0) > 70 or details.get("max", 0) > 85:
                    risk_factors.append("CPU利用率持续偏高，存在性能瓶颈风险")
            
            if result.item_name == "内存利用率":
                details = result.details
                if details.get("usage_percent", 0) > 75:
                    risk_factors.append("内存利用率偏高，存在资源耗尽风险")
        
        for result in report.results:
            if "告警" in result.item_name and result.status != HealthStatus.NORMAL:
                risk_factors.append("设备存在未处理的告警信息")
                break
        
        if not risk_factors:
            risk_factors.append("未发现明显的风险因素")
        
        return risk_factors
    
    @classmethod
    def _identify_positive_aspects(cls, report: InspectionReport,
                                    category_summaries: List[CategorySummary]) -> List[str]:
        positive = []
        
        normal_categories = [s for s in category_summaries if s.category_status == HealthStatus.NORMAL]
        if normal_categories:
            positive.append(
                f"以下 {len(normal_categories)} 个类别运行状态正常: "
                f"{', '.join([s.category_name for s in normal_categories])}"
            )
        
        normal_rate = report.passed_items / report.total_items if report.total_items > 0 else 0
        if normal_rate >= 0.9:
            positive.append(f"巡检通过率较高 ({normal_rate*100:.1f}%)，设备整体健康状况良好")
        
        for result in report.results:
            if result.item_name == "CPU利用率" and result.status == HealthStatus.NORMAL:
                positive.append("CPU利用率在正常范围内")
            
            if result.item_name == "内存利用率" and result.status == HealthStatus.NORMAL:
                positive.append("内存利用率在正常范围内")
        
        if not positive:
            positive.append("设备状态需要关注")
        
        return positive
    
    @classmethod
    def _generate_maintenance_tips(cls, report: InspectionReport) -> List[str]:
        tips = [
            "📅 定期巡检建议: 核心路由器建议每周巡检一次，关注CPU、内存、接口流量等关键指标",
            "🔄 配置备份建议: 每次配置变更后及时备份配置，建议定期对比running-config和saved-config",
            "📊 性能基线建议: 建立设备性能基线（CPU、内存、流量等），便于异常时对比分析",
            "📝 日志管理建议: 配置日志服务器，集中收集设备日志，便于故障排查",
            "⏰ 时间同步建议: 确保设备NTP配置正确，时间准确是故障排查的基础",
            "🔒 安全加固建议: 定期检查ACL规则、SSH配置、在线用户等安全相关配置",
        ]
        
        for result in report.results:
            if result.item_name == "活动告警" and result.status != HealthStatus.NORMAL:
                tips.append("⚠️ 当前存在活动告警，建议优先处理告警信息")
            
            if result.item_name == "配置差异" and "diff" in result.summary.lower():
                tips.append("📋 存在未保存的配置变更，建议确认是否需要保存")
        
        return tips


NE40E_INSPECTION_COMMANDS = {
    "system_basic": [
        InspectionItem(
            name="设备版本信息",
            command="display version",
            category="system_basic",
            description="查看设备型号、系统版本、运行时间",
            timeout=15
        ),
        InspectionItem(
            name="设备序列号",
            command="display esn",
            category="system_basic",
            description="查看设备的序列号",
            timeout=10
        ),
        InspectionItem(
            name="系统时间",
            command="display clock",
            category="system_basic",
            description="查看系统时间和时区配置",
            timeout=5
        ),
        InspectionItem(
            name="设备部件状态",
            command="display device",
            category="system_basic",
            description="查看设备所有部件及状态",
            timeout=20
        ),
        InspectionItem(
            name="设备详细信息",
            command="display device verbose",
            category="system_basic",
            description="查看设备部件详细信息",
            timeout=30
        ),
        InspectionItem(
            name="License信息",
            command="display license",
            category="system_basic",
            description="查看License状态和资源使用情况",
            timeout=15
        ),
        InspectionItem(
            name="NTP状态",
            command="display ntp-service status",
            category="system_basic",
            description="查看NTP时间同步状态",
            timeout=10
        ),
        InspectionItem(
            name="NTP会话",
            command="display ntp-service sessions",
            category="system_basic",
            description="查看NTP会话信息",
            timeout=10
        ),
    ],
    
    "resource_usage": [
        InspectionItem(
            name="CPU利用率",
            command="display cpu-usage",
            category="resource_usage",
            description="查看CPU利用率",
            timeout=10
        ),
        InspectionItem(
            name="CPU历史统计",
            command="display cpu-usage history",
            category="resource_usage",
            description="查看CPU利用率历史统计",
            timeout=10
        ),
        InspectionItem(
            name="内存利用率",
            command="display memory-usage",
            category="resource_usage",
            description="查看内存利用率",
            timeout=10
        ),
        InspectionItem(
            name="温度监控",
            command="display temperature all",
            category="resource_usage",
            description="查看所有单板温度",
            timeout=15
        ),
        InspectionItem(
            name="风扇状态",
            command="display fan",
            category="resource_usage",
            description="查看风扇状态",
            timeout=10
        ),
        InspectionItem(
            name="电源状态",
            command="display power",
            category="resource_usage",
            description="查看电源信息和状态",
            timeout=10
        ),
    ],
    
    "interface": [
        InspectionItem(
            name="接口IP摘要",
            command="display ip interface brief",
            category="interface",
            description="查看接口IP简要信息",
            timeout=15
        ),
        InspectionItem(
            name="接口描述",
            command="display interface description",
            category="interface",
            description="查看接口描述和状态",
            timeout=15
        ),
        InspectionItem(
            name="接口简要状态",
            command="display interface brief",
            category="interface",
            description="查看所有接口简要状态",
            timeout=20
        ),
        InspectionItem(
            name="接口计数器",
            command="display counters",
            category="interface",
            description="查看接口流量计数器",
            timeout=15
        ),
        InspectionItem(
            name="接口错误统计",
            command="display counters error",
            category="interface",
            description="查看接口错误统计",
            timeout=15
        ),
        InspectionItem(
            name="光模块信息",
            command="display transceiver",
            category="interface",
            description="查看光模块信息",
            timeout=20
        ),
        InspectionItem(
            name="光模块诊断",
            command="display transceiver diagnosis",
            category="interface",
            description="查看光模块诊断信息",
            timeout=20
        ),
    ],
    
    "routing": [
        InspectionItem(
            name="IPv4路由表",
            command="display ip routing-table",
            category="routing",
            description="查看IPv4路由表",
            timeout=30
        ),
        InspectionItem(
            name="路由表统计",
            command="display ip routing-table statistics",
            category="routing",
            description="查看路由表统计信息",
            timeout=10
        ),
        InspectionItem(
            name="FIB表",
            command="display fib",
            category="routing",
            description="查看转发信息库",
            timeout=30
        ),
        InspectionItem(
            name="IPv6路由表",
            command="display ipv6 routing-table",
            category="routing",
            description="查看IPv6路由表",
            timeout=20
        ),
    ],
    
    "protocol_ospf": [
        InspectionItem(
            name="OSPF概览",
            command="display ospf brief",
            category="protocol_ospf",
            description="查看OSPF协议概览",
            timeout=15
        ),
        InspectionItem(
            name="OSPF邻居",
            command="display ospf peer",
            category="protocol_ospf",
            description="查看OSPF邻居信息",
            timeout=15
        ),
        InspectionItem(
            name="OSPF邻居简要",
            command="display ospf peer brief",
            category="protocol_ospf",
            description="查看OSPF邻居简要信息",
            timeout=10
        ),
        InspectionItem(
            name="OSPF链路状态数据库",
            command="display ospf lsdb",
            category="protocol_ospf",
            description="查看OSPF链路状态数据库",
            timeout=20
        ),
        InspectionItem(
            name="OSPF路由",
            command="display ospf routing",
            category="protocol_ospf",
            description="查看OSPF计算的路由",
            timeout=15
        ),
        InspectionItem(
            name="OSPF接口",
            command="display ospf interface",
            category="protocol_ospf",
            description="查看OSPF接口信息",
            timeout=15
        ),
    ],
    
    "protocol_bgp": [
        InspectionItem(
            name="BGP概览",
            command="display bgp peer",
            category="protocol_bgp",
            description="查看BGP对等体信息",
            timeout=20
        ),
        InspectionItem(
            name="BGP IPv4单播路由",
            command="display bgp routing-table",
            category="protocol_bgp",
            description="查看BGP IPv4单播路由表",
            timeout=30
        ),
        InspectionItem(
            name="BGP IPv6单播路由",
            command="display bgp ipv6 routing-table",
            category="protocol_bgp",
            description="查看BGP IPv6单播路由表",
            timeout=20
        ),
        InspectionItem(
            name="BGP VPNv4路由",
            command="display bgp vpnv4 all routing-table",
            category="protocol_bgp",
            description="查看BGP VPNv4路由表",
            timeout=20
        ),
    ],
    
    "protocol_isis": [
        InspectionItem(
            name="IS-IS邻居",
            command="display isis peer",
            category="protocol_isis",
            description="查看IS-IS邻居信息",
            timeout=15
        ),
        InspectionItem(
            name="IS-IS接口",
            command="display isis interface",
            category="protocol_isis",
            description="查看IS-IS接口信息",
            timeout=15
        ),
        InspectionItem(
            name="IS-IS路由",
            command="display isis route",
            category="protocol_isis",
            description="查看IS-IS路由信息",
            timeout=15
        ),
    ],
    
    "l2_network": [
        InspectionItem(
            name="MAC地址表",
            command="display mac-address",
            category="l2_network",
            description="查看MAC地址表",
            timeout=20
        ),
        InspectionItem(
            name="ARP表",
            command="display arp all",
            category="l2_network",
            description="查看ARP表",
            timeout=20
        ),
        InspectionItem(
            name="ND表",
            command="display ipv6 neighbors",
            category="l2_network",
            description="查看IPv6邻居发现表",
            timeout=15
        ),
        InspectionItem(
            name="VLAN信息",
            command="display vlan",
            category="l2_network",
            description="查看VLAN信息",
            timeout=15
        ),
        InspectionItem(
            name="生成树状态",
            command="display stp brief",
            category="l2_network",
            description="查看生成树协议状态",
            timeout=15
        ),
        InspectionItem(
            name="链路聚合",
            command="display eth-trunk",
            category="l2_network",
            description="查看链路聚合信息",
            timeout=15
        ),
        InspectionItem(
            name="LLDP邻居",
            command="display lldp neighbor brief",
            category="l2_network",
            description="查看LLDP邻居信息",
            timeout=10
        ),
    ],
    
    "security": [
        InspectionItem(
            name="ACL规则",
            command="display acl all",
            category="security",
            description="查看所有ACL规则",
            timeout=20
        ),
        InspectionItem(
            name="在线用户",
            command="display users",
            category="security",
            description="查看在线用户",
            timeout=10
        ),
        InspectionItem(
            name="用户界面",
            command="display user-interface",
            category="security",
            description="查看用户界面配置",
            timeout=10
        ),
        InspectionItem(
            name="SSH用户",
            command="display ssh user-information",
            category="security",
            description="查看SSH用户信息",
            timeout=10
        ),
        InspectionItem(
            name="SSH会话",
            command="display ssh server status",
            category="security",
            description="查看SSH服务器状态",
            timeout=10
        ),
    ],
    
    "logs_alarms": [
        InspectionItem(
            name="日志缓存",
            command="display logbuffer",
            category="logs_alarms",
            description="查看日志缓存",
            timeout=20
        ),
        InspectionItem(
            name="告警缓存",
            command="display trapbuffer",
            category="logs_alarms",
            description="查看告警缓存",
            timeout=15
        ),
        InspectionItem(
            name="活动告警",
            command="display alarm active",
            category="logs_alarms",
            description="查看活动告警",
            timeout=15
        ),
        InspectionItem(
            name="历史告警",
            command="display alarm history",
            category="logs_alarms",
            description="查看历史告警",
            timeout=15
        ),
    ],
    
    "configuration": [
        InspectionItem(
            name="当前配置",
            command="display current-configuration",
            category="configuration",
            description="查看设备当前生效的配置",
            timeout=60
        ),
        InspectionItem(
            name="已保存配置",
            command="display saved-configuration",
            category="configuration",
            description="查看已保存的配置",
            timeout=30
        ),
        InspectionItem(
            name="配置差异",
            command="display configuration diff",
            category="configuration",
            description="查看当前配置与保存配置的差异",
            timeout=15
        ),
        InspectionItem(
            name="启动配置",
            command="display startup",
            category="configuration",
            description="查看启动配置信息",
            timeout=10
        ),
    ],
    
    "diagnostic": [
        InspectionItem(
            name="诊断信息",
            command="display diagnostic-information",
            category="diagnostic",
            description="采集诊断信息(超时限制: 60秒)",
            timeout=60
        ),
    ],
    
    "mpls_vpn": [
        InspectionItem(
            name="LSP信息",
            command="display mpls lsp",
            category="mpls_vpn",
            description="查看MPLS LSP信息",
            timeout=20
        ),
        InspectionItem(
            name="VPN实例",
            command="display ip vpn-instance",
            category="mpls_vpn",
            description="查看VPN实例信息",
            timeout=15
        ),
        InspectionItem(
            name="LDP邻居",
            command="display mpls ldp peer",
            category="mpls_vpn",
            description="查看LDP邻居信息",
            timeout=15
        ),
        InspectionItem(
            name="LDP会话",
            command="display mpls ldp session",
            category="mpls_vpn",
            description="查看LDP会话信息",
            timeout=15
        ),
    ],
    
    "qos": [
        InspectionItem(
            name="QoS队列统计",
            command="display qos queue-statistics interface",
            category="qos",
            description="查看QoS队列统计",
            timeout=20
        ),
        InspectionItem(
            name="流量统计",
            command="display traffic-statistics",
            category="qos",
            description="查看流量统计",
            timeout=20
        ),
    ],
}


class SSHConnection:
    MAX_COMMAND_TIMEOUT = 60
    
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
            time.sleep(0.5)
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


class ResultParser:
    @staticmethod
    def parse_version(output: str) -> Dict[str, Any]:
        result = {"model": "", "version": "", "uptime": ""}
        
        model_match = re.search(r"(NE40E[-\w]*)", output, re.IGNORECASE)
        if model_match:
            result["model"] = model_match.group(1)
        
        version_match = re.search(r"Version\s+([\d.()\w]+)", output, re.IGNORECASE)
        if version_match:
            result["version"] = version_match.group(1)
        
        uptime_match = re.search(r"uptime\s+is\s+([^,\n]+)", output, re.IGNORECASE)
        if uptime_match:
            result["uptime"] = uptime_match.group(1).strip()
        
        return result
    
    @staticmethod
    def parse_cpu_usage(output: str) -> Dict[str, Any]:
        result = {"current": 0, "1_min": 0, "5_min": 0, "max": 0}
        
        current_match = re.search(r"System cpu use rate is\s*:\s*(\d+)%", output)
        if current_match:
            result["current"] = int(current_match.group(1))
        
        avg_match = re.search(r"five seconds:\s*(\d+)%\s*;\s*one minute:\s*(\d+)%\s*;\s*five minutes:\s*(\d+)%", output)
        if avg_match:
            result["5_sec"] = int(avg_match.group(1))
            result["1_min"] = int(avg_match.group(2))
            result["5_min"] = int(avg_match.group(3))
        
        max_match = re.search(r"Max CPU Usage\s*:\s*(\d+)%", output)
        if max_match:
            result["max"] = int(max_match.group(1))
        
        return result
    
    @staticmethod
    def parse_memory_usage(output: str) -> Dict[str, Any]:
        result = {"total_kb": 0, "used_kb": 0, "usage_percent": 0}
        
        total_match = re.search(r"System Total Memory Is:\s*(\d+)", output)
        if total_match:
            result["total_kb"] = int(total_match.group(1))
        
        used_match = re.search(r"Total Memory Used Is:\s*(\d+)", output)
        if used_match:
            result["used_kb"] = int(used_match.group(1))
        
        percent_match = re.search(r"Memory Using Percentage Is:\s*(\d+)%", output)
        if percent_match:
            result["usage_percent"] = int(percent_match.group(1))
        
        return result
    
    @staticmethod
    def parse_device_status(output: str) -> Dict[str, Any]:
        result = {"slots": [], "abnormal_count": 0}
        
        lines = output.split("\n")
        in_table = False
        
        for line in lines:
            if "Slot #" in line and "Type" in line:
                in_table = True
                continue
            
            if in_table and line.strip() and not line.startswith("-"):
                parts = line.split()
                if len(parts) >= 5:
                    slot_info = {
                        "slot": parts[0] if len(parts) > 0 else "",
                        "type": parts[1] if len(parts) > 1 else "",
                        "online": parts[2] if len(parts) > 2 else "",
                        "register": parts[3] if len(parts) > 3 else "",
                        "status": parts[4] if len(parts) > 4 else "",
                    }
                    result["slots"].append(slot_info)
                    
                    if slot_info["status"].upper() not in ["NORMAL", "NA"]:
                        result["abnormal_count"] += 1
        
        return result
    
    @staticmethod
    def parse_interface_brief(output: str) -> Dict[str, Any]:
        result = {"interfaces": [], "up_count": 0, "down_count": 0}
        
        lines = output.split("\n")
        in_table = False
        
        for line in lines:
            if ("Interface" in line and "IP Address" in line) or \
               ("Interface" in line and "PHY" in line and "Protocol" in line):
                in_table = True
                continue
            
            if in_table and line.strip() and not line.startswith("-"):
                parts = line.split()
                if len(parts) >= 3:
                    intf_info = {
                        "interface": parts[0],
                        "phy_status": parts[1] if len(parts) > 1 else "",
                        "protocol_status": parts[2] if len(parts) > 2 else "",
                    }
                    result["interfaces"].append(intf_info)
                    
                    if intf_info["phy_status"].upper() == "UP":
                        result["up_count"] += 1
                    elif intf_info["phy_status"].upper() in ["DOWN", "ADMIN DOWN"]:
                        result["down_count"] += 1
        
        return result
    
    @staticmethod
    def determine_health_status(category: str, details: Dict[str, Any]) -> HealthStatus:
        thresholds = {
            "cpu_warning": 70,
            "cpu_critical": 90,
            "memory_warning": 75,
            "memory_critical": 90,
            "temp_warning": 45,
            "temp_critical": 60,
        }
        
        if category == "cpu_usage":
            current = details.get("current", 0)
            max_val = details.get("max", 0)
            if current >= thresholds["cpu_critical"] or max_val >= thresholds["cpu_critical"]:
                return HealthStatus.CRITICAL
            elif current >= thresholds["cpu_warning"] or max_val >= thresholds["cpu_warning"]:
                return HealthStatus.WARNING
            return HealthStatus.NORMAL
        
        if category == "memory_usage":
            percent = details.get("usage_percent", 0)
            if percent >= thresholds["memory_critical"]:
                return HealthStatus.CRITICAL
            elif percent >= thresholds["memory_warning"]:
                return HealthStatus.WARNING
            return HealthStatus.NORMAL
        
        if category == "device_status":
            if details.get("abnormal_count", 0) > 0:
                return HealthStatus.CRITICAL
            return HealthStatus.NORMAL
        
        return HealthStatus.UNKNOWN


class NE40EInspector:
    MAX_TOTAL_TIMEOUT = 270
    
    def __init__(self, host: str, username: str, password: str, 
                 port: int = 22, categories: Optional[List[str]] = None):
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.ssh = None
        self._start_time = None
        self._lock = threading.Lock()
        
        if categories is None:
            self.categories = list(NE40E_INSPECTION_COMMANDS.keys())
        else:
            self.categories = [c for c in categories if c in NE40E_INSPECTION_COMMANDS]
        
        self._fast_categories = [
            "system_basic", "resource_usage", "interface", 
            "routing", "l2_network", "security", "logs_alarms",
            "configuration", "protocol_ospf", "protocol_bgp"
        ]
        self._slow_categories = [
            "diagnostic", "mpls_vpn", "qos", "protocol_isis"
        ]
    
    def _check_timeout(self) -> bool:
        if self._start_time is None:
            return False
        elapsed = time.time() - self._start_time
        return elapsed >= self.MAX_TOTAL_TIMEOUT
    
    def _get_all_inspection_items(self) -> List[InspectionItem]:
        items = []
        for category in self.categories:
            if category in NE40E_INSPECTION_COMMANDS:
                items.extend(NE40E_INSPECTION_COMMANDS[category])
        return items
    
    def _extract_device_info(self, results: List[InspectionResult]) -> DeviceInfo:
        device_info = DeviceInfo(ip_address=self.host)
        
        for result in results:
            if result.item_name == "设备版本信息" and result.status != HealthStatus.UNKNOWN:
                parsed = ResultParser.parse_version(result.raw_output)
                device_info.model = parsed.get("model", "")
                device_info.software_version = parsed.get("version", "")
                device_info.uptime = parsed.get("uptime", "")
            
            if result.item_name == "设备序列号" and result.raw_output:
                esn_match = re.search(r"ESN\s*[:：]\s*(\S+)", result.raw_output, re.IGNORECASE)
                if esn_match:
                    device_info.serial_number = esn_match.group(1)
        
        return device_info
    
    def _execute_single_inspection(self, item: InspectionItem) -> InspectionResult:
        if self._check_timeout():
            return InspectionResult(
                item_name=item.name,
                command=item.command,
                category=item.category,
                raw_output="",
                status=HealthStatus.UNKNOWN,
                summary="巡检超时跳过",
                execution_time=0,
                error_message="整体巡检时间限制，跳过此项"
            )
        
        start_time = time.perf_counter()
        
        try:
            output = self.ssh.execute_command(item.command, timeout=item.timeout)
            elapsed = time.perf_counter() - start_time
            
            summary = f"命令执行成功，输出 {len(output)} 字符"
            status = HealthStatus.NORMAL
            details = {}
            
            if item.name == "CPU利用率":
                details = ResultParser.parse_cpu_usage(output)
                status = ResultParser.determine_health_status("cpu_usage", details)
                summary = f"当前CPU: {details.get('current', 0)}%, 1分钟: {details.get('1_min', 0)}%, 5分钟: {details.get('5_min', 0)}%"
            
            elif item.name == "内存利用率":
                details = ResultParser.parse_memory_usage(output)
                status = ResultParser.determine_health_status("memory_usage", details)
                summary = f"内存使用率: {details.get('usage_percent', 0)}%"
            
            elif item.name == "设备部件状态":
                details = ResultParser.parse_device_status(output)
                status = ResultParser.determine_health_status("device_status", details)
                summary = f"板卡数量: {len(details.get('slots', []))}, 异常: {details.get('abnormal_count', 0)}"
            
            elif "告警" in item.name or "alarm" in item.command.lower():
                if "No alarm" in output or len(output.strip().split("\n")) < 5:
                    summary = "无活动告警"
                    status = HealthStatus.NORMAL
                else:
                    summary = "存在告警信息，请查看详情"
                    status = HealthStatus.WARNING
            
            elif "error" in item.command.lower() or "错误" in item.name:
                error_lines = [l for l in output.split("\n") if l.strip() and not l.startswith("-")]
                if len(error_lines) > 2:
                    summary = f"发现 {len(error_lines) - 2} 个接口错误"
                    status = HealthStatus.WARNING
                else:
                    summary = "无接口错误"
                    status = HealthStatus.NORMAL
            
            return InspectionResult(
                item_name=item.name,
                command=item.command,
                category=item.category,
                raw_output=output,
                status=status,
                summary=summary,
                details=details,
                execution_time=elapsed
            )
            
        except Exception as e:
            elapsed = time.perf_counter() - start_time
            return InspectionResult(
                item_name=item.name,
                command=item.command,
                category=item.category,
                raw_output="",
                status=HealthStatus.UNKNOWN,
                summary=f"执行失败: {str(e)[:50]}",
                execution_time=elapsed,
                error_message=str(e)
            )
    
    def run_inspection(self) -> InspectionReport:
        self._start_time = time.time()
        inspection_start_time = time.perf_counter()
        
        print(f"\n{'='*60}")
        print(f"华为NE40E-X16 路由器深度巡检")
        print(f"{'='*60}")
        print(f"目标设备: {self.host}")
        print(f"开始时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"巡检类别: {', '.join(self.categories)}")
        print(f"{'='*60}\n")
        
        items = self._get_all_inspection_items()
        total_items = len(items)
        print(f"总巡检项数: {total_items}")
        print(f"超时限制: {self.MAX_TOTAL_TIMEOUT}秒\n")
        
        try:
            print("正在建立SSH连接...")
            self.ssh = SSHConnection(
                host=self.host,
                username=self.username,
                password=self.password,
                port=self.port
            )
            self.ssh.connect()
            print("SSH连接建立成功\n")
            
        except Exception as e:
            print(f"SSH连接失败: {e}")
            raise
        
        results = []
        completed = 0
        
        for item in items:
            if self._check_timeout():
                print(f"\n⚠️  警告: 已接近总时间限制 ({self.MAX_TOTAL_TIMEOUT}秒)，剩余巡检项将跳过")
                break
            
            print(f"[{completed+1}/{total_items}] 执行: {item.name}...", end=" ", flush=True)
            result = self._execute_single_inspection(item)
            results.append(result)
            completed += 1
            
            status_symbol = {
                HealthStatus.NORMAL: "✓",
                HealthStatus.WARNING: "⚠",
                HealthStatus.CRITICAL: "✗",
                HealthStatus.UNKNOWN: "?"
            }.get(result.status, "?")
            
            print(f"{status_symbol} {result.summary} ({result.execution_time:.2f}s)")
        
        self.ssh.disconnect()
        
        total_execution_time = time.perf_counter() - inspection_start_time
        
        device_info = self._extract_device_info(results)
        
        passed = sum(1 for r in results if r.status == HealthStatus.NORMAL)
        warning = sum(1 for r in results if r.status == HealthStatus.WARNING)
        critical = sum(1 for r in results if r.status == HealthStatus.CRITICAL)
        
        report = InspectionReport(
            device_info=device_info,
            inspection_time=datetime.now(),
            total_items=len(results),
            passed_items=passed,
            warning_items=warning,
            critical_items=critical,
            results=results,
            total_execution_time=total_execution_time
        )
        
        print(f"\n{'='*60}")
        print("巡检完成")
        print(f"{'='*60}")
        print(f"设备型号: {device_info.model or '未知'}")
        print(f"软件版本: {device_info.software_version or '未知'}")
        print(f"运行时间: {device_info.uptime or '未知'}")
        print(f"\n执行统计:")
        print(f"  总巡检项: {report.total_items}")
        print(f"  正常项: {report.passed_items}")
        print(f"  警告项: {report.warning_items}")
        print(f"  严重项: {report.critical_items}")
        print(f"  总耗时: {report.total_execution_time:.2f}秒")
        print(f"  整体状态: {report.overall_status.value}")
        
        return report


class ReportFormatter:
    STATUS_COLORS = {
        HealthStatus.NORMAL: "#28a745",
        HealthStatus.WARNING: "#ffc107",
        HealthStatus.CRITICAL: "#dc3545",
        HealthStatus.UNKNOWN: "#6c757d",
    }
    
    STATUS_BG_COLORS = {
        HealthStatus.NORMAL: "#d4edda",
        HealthStatus.WARNING: "#fff3cd",
        HealthStatus.CRITICAL: "#f8d7da",
        HealthStatus.UNKNOWN: "#e2e3e5",
    }
    
    CATEGORY_NAMES = {
        "system_basic": "系统基础信息",
        "resource_usage": "资源使用情况",
        "interface": "接口状态",
        "routing": "路由表",
        "protocol_ospf": "OSPF协议",
        "protocol_bgp": "BGP协议",
        "protocol_isis": "IS-IS协议",
        "l2_network": "二层网络",
        "security": "安全配置",
        "logs_alarms": "日志告警",
        "configuration": "配置信息",
        "diagnostic": "诊断信息",
        "mpls_vpn": "MPLS/VPN",
        "qos": "QoS信息",
    }
    
    @staticmethod
    def _get_score_color(score: float) -> str:
        if score >= 80:
            return "#28a745"
        elif score >= 60:
            return "#ffc107"
        else:
            return "#dc3545"
    
    @staticmethod
    def _get_score_label(score: float) -> str:
        if score >= 90:
            return "优秀"
        elif score >= 80:
            return "良好"
        elif score >= 70:
            return "一般"
        elif score >= 60:
            return "较差"
        else:
            return "危险"
    
    @classmethod
    def generate_html_report(cls, report: InspectionReport) -> str:
        health_summary = DeviceStatusAnalyzer.analyze_report(report)
        
        status_colors = cls.STATUS_COLORS
        status_bg_colors = cls.STATUS_BG_COLORS
        category_names = cls.CATEGORY_NAMES
        
        score_color = cls._get_score_color(health_summary.overall_score)
        score_label = cls._get_score_label(health_summary.overall_score)
        
        html = f"""
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>华为NE40E-X16 巡检报告</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: 'Microsoft YaHei', Arial, sans-serif; background: #f5f5f5; padding: 20px; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .header {{ background: linear-gradient(135deg, #1e3a5f 0%, #2d5a87 100%); color: white; padding: 30px; border-radius: 8px 8px 0 0; }}
        .header h1 {{ font-size: 24px; margin-bottom: 10px; }}
        .header .subtitle {{ font-size: 14px; opacity: 0.9; }}
        .content {{ padding: 30px; }}
        .section {{ margin-bottom: 30px; }}
        .section-title {{ font-size: 18px; font-weight: bold; color: #1e3a5f; border-bottom: 2px solid #2d5a87; padding-bottom: 10px; margin-bottom: 20px; }}
        .device-info {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; }}
        .info-card {{ background: #f8f9fa; padding: 15px; border-radius: 6px; border-left: 4px solid #2d5a87; }}
        .info-card .label {{ font-size: 12px; color: #6c757d; margin-bottom: 5px; }}
        .info-card .value {{ font-size: 16px; font-weight: bold; color: #1e3a5f; }}
        .status-overview {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 15px; text-align: center; }}
        .status-card {{ padding: 20px; border-radius: 8px; }}
        .status-card .count {{ font-size: 32px; font-weight: bold; margin-bottom: 5px; }}
        .status-card .label {{ font-size: 14px; }}
        .score-card {{ text-align: center; padding: 30px; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); border-radius: 12px; color: white; }}
        .score-card .score {{ font-size: 64px; font-weight: bold; margin-bottom: 10px; }}
        .score-card .score-label {{ font-size: 20px; opacity: 0.9; }}
        .score-card .score-desc {{ font-size: 14px; opacity: 0.8; margin-top: 10px; }}
        .two-column {{ display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }}
        @media (max-width: 768px) {{ .two-column {{ grid-template-columns: 1fr; }} }}
        .summary-box {{ background: #f8f9fa; border-radius: 8px; padding: 20px; }}
        .summary-box h4 {{ margin-bottom: 15px; color: #1e3a5f; border-bottom: 1px solid #dee2e6; padding-bottom: 10px; }}
        .summary-box ul {{ padding-left: 20px; }}
        .summary-box li {{ margin-bottom: 10px; line-height: 1.6; }}
        .summary-box .warning-text {{ color: #856404; }}
        .summary-box .danger-text {{ color: #721c24; }}
        .summary-box .success-text {{ color: #155724; }}
        .category-table {{ width: 100%; border-collapse: collapse; }}
        .category-table th, .category-table td {{ padding: 12px 15px; text-align: left; border-bottom: 1px solid #dee2e6; }}
        .category-table th {{ background: #1e3a5f; color: white; font-weight: bold; }}
        .category-table tr:hover {{ background: #f8f9fa; }}
        .table-container {{ overflow-x: auto; }}
        table {{ width: 100%; border-collapse: collapse; }}
        th, td {{ padding: 12px 15px; text-align: left; border-bottom: 1px solid #dee2e6; }}
        th {{ background: #1e3a5f; color: white; font-weight: bold; }}
        tr:hover {{ background: #f8f9fa; }}
        .status-badge {{ display: inline-block; padding: 4px 10px; border-radius: 4px; font-size: 12px; font-weight: bold; }}
        .footer {{ background: #f8f9fa; padding: 20px; text-align: center; color: #6c757d; font-size: 12px; border-radius: 0 0 8px 8px; }}
        .category-group {{ margin-bottom: 25px; }}
        .category-header {{ background: #e9ecef; padding: 10px 15px; border-radius: 6px; font-weight: bold; color: #495057; margin-bottom: 10px; }}
        .alert-box {{ padding: 15px; border-radius: 6px; margin-bottom: 15px; border-left: 4px solid; }}
        .alert-danger {{ background: #f8d7da; border-color: #dc3545; color: #721c24; }}
        .alert-warning {{ background: #fff3cd; border-color: #ffc107; color: #856404; }}
        .alert-info {{ background: #d1ecf1; border-color: #17a2b8; color: #0c5460; }}
        .alert-success {{ background: #d4edda; border-color: #28a745; color: #155724; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔍 华为NE40E-X16 路由器深度巡检报告</h1>
            <div class="subtitle">生成时间: {report.inspection_time.strftime('%Y-%m-%d %H:%M:%S')}</div>
        </div>
        
        <div class="content">
            <div class="section">
                <div class="section-title">📋 设备基本信息</div>
                <div class="device-info">
                    <div class="info-card">
                        <div class="label">设备IP地址</div>
                        <div class="value">{report.device_info.ip_address}</div>
                    </div>
                    <div class="info-card">
                        <div class="label">设备型号</div>
                        <div class="value">{report.device_info.model or '未知'}</div>
                    </div>
                    <div class="info-card">
                        <div class="label">软件版本</div>
                        <div class="value">{report.device_info.software_version or '未知'}</div>
                    </div>
                    <div class="info-card">
                        <div class="label">运行时间</div>
                        <div class="value">{report.device_info.uptime or '未知'}</div>
                    </div>
                    <div class="info-card">
                        <div class="label">设备序列号</div>
                        <div class="value">{report.device_info.serial_number or '未知'}</div>
                    </div>
                    <div class="info-card">
                        <div class="label">巡检耗时</div>
                        <div class="value">{report.total_execution_time:.2f}秒</div>
                    </div>
                </div>
            </div>
            
            <div class="section">
                <div class="section-title">📊 设备健康评分</div>
                <div class="score-card">
                    <div class="score" style="color: {score_color};">{health_summary.overall_score}</div>
                    <div class="score-label">{score_label}</div>
                    <div class="score-desc">基于 {report.total_items} 项巡检指标综合评估</div>
                </div>
            </div>
            
            <div class="section">
                <div class="section-title">📈 巡检状态概览</div>
                <div class="status-overview">
                    <div class="status-card" style="background: {status_bg_colors[HealthStatus.NORMAL]};">
                        <div class="count" style="color: {status_colors[HealthStatus.NORMAL]};">{report.passed_items}</div>
                        <div class="label" style="color: {status_colors[HealthStatus.NORMAL]};">正常</div>
                    </div>
                    <div class="status-card" style="background: {status_bg_colors[HealthStatus.WARNING]};">
                        <div class="count" style="color: {status_colors[HealthStatus.WARNING]};">{report.warning_items}</div>
                        <div class="label" style="color: {status_colors[HealthStatus.WARNING]};">警告</div>
                    </div>
                    <div class="status-card" style="background: {status_bg_colors[HealthStatus.CRITICAL]};">
                        <div class="count" style="color: {status_colors[HealthStatus.CRITICAL]};">{report.critical_items}</div>
                        <div class="label" style="color: {status_colors[HealthStatus.CRITICAL]};">严重</div>
                    </div>
                    <div class="status-card" style="background: {status_bg_colors[HealthStatus.UNKNOWN]};">
                        <div class="count" style="color: {status_colors[HealthStatus.UNKNOWN]};">{report.total_items - report.passed_items - report.warning_items - report.critical_items}</div>
                        <div class="label" style="color: {status_colors[HealthStatus.UNKNOWN]};">未知</div>
                    </div>
                    <div class="status-card" style="background: {status_bg_colors[report.overall_status]};">
                        <div class="count" style="color: {status_colors[report.overall_status]};">{report.overall_status.value}</div>
                        <div class="label" style="color: {status_colors[report.overall_status]};">整体状态</div>
                    </div>
                </div>
            </div>
            
            <div class="section">
                <div class="section-title">📊 巡检类别状态汇总</div>
                <div class="table-container">
                    <table class="category-table">
                        <thead>
                            <tr>
                                <th>类别名称</th>
                                <th>巡检项数</th>
                                <th>正常</th>
                                <th>警告</th>
                                <th>严重</th>
                                <th>类别状态</th>
                            </tr>
                        </thead>
                        <tbody>
"""
        
        for summary in health_summary.category_summaries:
            cat_status_color = status_colors.get(summary.category_status, "#6c757d")
            html += f"""
                            <tr>
                                <td><strong>{summary.category_name}</strong></td>
                                <td>{summary.total_items}</td>
                                <td style="color: {status_colors[HealthStatus.NORMAL]};">{summary.passed_items}</td>
                                <td style="color: {status_colors[HealthStatus.WARNING]};">{summary.warning_items}</td>
                                <td style="color: {status_colors[HealthStatus.CRITICAL]};">{summary.critical_items}</td>
                                <td><span class="status-badge" style="background: {cat_status_color}; color: white;">{summary.category_status.value}</span></td>
                            </tr>
"""
        
        html += """
                        </tbody>
                    </table>
                </div>
            </div>
"""
        
        if health_summary.critical_issues or health_summary.warning_issues:
            html += """
            <div class="section">
                <div class="section-title">🚨 问题汇总</div>
"""
            
            if health_summary.critical_issues:
                html += """
                <div class="alert-box alert-danger">
                    <strong>🔴 严重问题 (需要立即处理):</strong>
                    <ul style="margin-top: 10px;">
"""
                for issue in health_summary.critical_issues[:10]:
                    html += f"                        <li>{issue}</li>\n"
                if len(health_summary.critical_issues) > 10:
                    html += f"                        <li>... 还有 {len(health_summary.critical_issues) - 10} 个严重问题，请查看详情</li>\n"
                html += """
                    </ul>
                </div>
"""
            
            if health_summary.warning_issues:
                html += """
                <div class="alert-box alert-warning">
                    <strong>🟡 警告问题 (建议尽快排查):</strong>
                    <ul style="margin-top: 10px;">
"""
                for issue in health_summary.warning_issues[:10]:
                    html += f"                        <li>{issue}</li>\n"
                if len(health_summary.warning_issues) > 10:
                    html += f"                        <li>... 还有 {len(health_summary.warning_issues) - 10} 个警告问题，请查看详情</li>\n"
                html += """
                    </ul>
                </div>
"""
            
            html += """
            </div>
"""
        
        if health_summary.recommendations:
            html += f"""
            <div class="section">
                <div class="section-title">💡 处理建议</div>
                <div class="summary-box">
                    <ul>
"""
            for rec in health_summary.recommendations:
                html += f"                        <li>{rec}</li>\n"
            html += """
                    </ul>
                </div>
            </div>
"""
        
        html += f"""
            <div class="section">
                <div class="section-title">📋 设备状态综合评估</div>
                <div class="two-column">
                    <div class="summary-box">
                        <h4>⚠️ 风险因素分析</h4>
                        <ul>
"""
        for risk in health_summary.risk_factors:
            html += f"                            <li class='warning-text'>{risk}</li>\n"
        html += """
                        </ul>
                    </div>
                    
                    <div class="summary-box">
                        <h4>✅ 设备亮点</h4>
                        <ul>
"""
        for positive in health_summary.positive_aspects:
            html += f"                            <li class='success-text'>{positive}</li>\n"
        html += """
                        </ul>
                    </div>
                </div>
            </div>
            
            <div class="section">
                <div class="section-title">🔧 日常维护建议</div>
                <div class="summary-box">
                    <ul>
"""
        for tip in health_summary.maintenance_tips:
            html += f"                        <li>{tip}</li>\n"
        html += """
                    </ul>
                </div>
            </div>
"""
        
        results_by_category = {}
        for result in report.results:
            if result.category not in results_by_category:
                results_by_category[result.category] = []
            results_by_category[result.category].append(result)
        
        html += """
            <div class="section">
                <div class="section-title">📝 巡检详情</div>
"""
        
        for category, category_results in results_by_category.items():
            cat_name = category_names.get(category, category)
            html += f"""
                <div class="category-group">
                    <div class="category-header">📁 {cat_name} ({len(category_results)}项)</div>
                    <div class="table-container">
                        <table>
                            <thead>
                                <tr>
                                    <th>序号</th>
                                    <th>巡检项</th>
                                    <th>命令</th>
                                    <th>状态</th>
                                    <th>摘要</th>
                                    <th>耗时</th>
                                </tr>
                            </thead>
                            <tbody>
"""
            
            for idx, result in enumerate(category_results, 1):
                status_color = status_colors.get(result.status, "#6c757d")
                html += f"""
                                <tr>
                                    <td>{idx}</td>
                                    <td><strong>{result.item_name}</strong></td>
                                    <td><code>{result.command}</code></td>
                                    <td><span class="status-badge" style="background: {status_color}; color: white;">{result.status.value}</span></td>
                                    <td>{result.summary}</td>
                                    <td>{result.execution_time:.2f}s</td>
                                </tr>
"""
            
            html += """
                            </tbody>
                        </table>
                    </div>
                </div>
"""
        
        html += f"""
            </div>
        </div>
        
        <div class="footer">
            <p>本报告由华为NE40E-X16巡检程序自动生成</p>
            <p>生成时间: {report.inspection_time.strftime('%Y-%m-%d %H:%M:%S')} | 总巡检项: {report.total_items} | 健康评分: {health_summary.overall_score}</p>
        </div>
    </div>
</body>
</html>
"""
        return html
    
    @classmethod
    def generate_text_report(cls, report: InspectionReport) -> str:
        health_summary = DeviceStatusAnalyzer.analyze_report(report)
        category_names = cls.CATEGORY_NAMES
        
        lines = []
        lines.append("=" * 70)
        lines.append("华为NE40E-X16 路由器深度巡检报告")
        lines.append("=" * 70)
        lines.append(f"生成时间: {report.inspection_time.strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("")
        
        lines.append("-" * 70)
        lines.append("【设备基本信息】")
        lines.append("-" * 70)
        lines.append(f"  设备IP: {report.device_info.ip_address}")
        lines.append(f"  设备型号: {report.device_info.model or '未知'}")
        lines.append(f"  软件版本: {report.device_info.software_version or '未知'}")
        lines.append(f"  运行时间: {report.device_info.uptime or '未知'}")
        lines.append(f"  序列号: {report.device_info.serial_number or '未知'}")
        lines.append(f"  巡检耗时: {report.total_execution_time:.2f}秒")
        lines.append("")
        
        lines.append("-" * 70)
        lines.append("【设备健康评分】")
        lines.append("-" * 70)
        score_color = cls._get_score_color(health_summary.overall_score)
        score_label = cls._get_score_label(health_summary.overall_score)
        lines.append(f"  综合评分: {health_summary.overall_score} 分 ({score_label})")
        lines.append(f"  评估依据: 基于 {report.total_items} 项巡检指标综合计算")
        lines.append("")
        
        lines.append("-" * 70)
        lines.append("【巡检状态概览】")
        lines.append("-" * 70)
        lines.append(f"  总巡检项: {report.total_items}")
        lines.append(f"  正常项: {report.passed_items}")
        lines.append(f"  警告项: {report.warning_items}")
        lines.append(f"  严重项: {report.critical_items}")
        lines.append(f"  未知项: {report.total_items - report.passed_items - report.warning_items - report.critical_items}")
        lines.append(f"  整体状态: {report.overall_status.value}")
        lines.append("")
        
        lines.append("-" * 70)
        lines.append("【巡检类别状态汇总】")
        lines.append("-" * 70)
        lines.append(f"{'类别名称':<20} {'总数':<6} {'正常':<6} {'警告':<6} {'严重':<6} {'状态'}")
        lines.append("-" * 70)
        for summary in health_summary.category_summaries:
            lines.append(
                f"{summary.category_name:<20} "
                f"{summary.total_items:<6} "
                f"{summary.passed_items:<6} "
                f"{summary.warning_items:<6} "
                f"{summary.critical_items:<6} "
                f"{summary.category_status.value}"
            )
        lines.append("")
        
        if health_summary.critical_issues or health_summary.warning_issues:
            lines.append("-" * 70)
            lines.append("【问题汇总】")
            lines.append("-" * 70)
            
            if health_summary.critical_issues:
                lines.append("")
                lines.append("🔴 【严重问题】需要立即处理:")
                lines.append("-" * 50)
                for i, issue in enumerate(health_summary.critical_issues[:10], 1):
                    lines.append(f"  {i}. {issue}")
                if len(health_summary.critical_issues) > 10:
                    lines.append(f"  ... 还有 {len(health_summary.critical_issues) - 10} 个严重问题")
            
            if health_summary.warning_issues:
                lines.append("")
                lines.append("🟡 【警告问题】建议尽快排查:")
                lines.append("-" * 50)
                for i, issue in enumerate(health_summary.warning_issues[:10], 1):
                    lines.append(f"  {i}. {issue}")
                if len(health_summary.warning_issues) > 10:
                    lines.append(f"  ... 还有 {len(health_summary.warning_issues) - 10} 个警告问题")
            lines.append("")
        
        if health_summary.recommendations:
            lines.append("-" * 70)
            lines.append("【处理建议】")
            lines.append("-" * 70)
            for i, rec in enumerate(health_summary.recommendations, 1):
                lines.append(f"  {i}. {rec}")
            lines.append("")
        
        lines.append("-" * 70)
        lines.append("【设备状态综合评估】")
        lines.append("-" * 70)
        
        lines.append("")
        lines.append("⚠️ 风险因素分析:")
        lines.append("-" * 40)
        for i, risk in enumerate(health_summary.risk_factors, 1):
            lines.append(f"  {i}. {risk}")
        
        lines.append("")
        lines.append("✅ 设备亮点:")
        lines.append("-" * 40)
        for i, positive in enumerate(health_summary.positive_aspects, 1):
            lines.append(f"  {i}. {positive}")
        lines.append("")
        
        lines.append("-" * 70)
        lines.append("【日常维护建议】")
        lines.append("-" * 70)
        for i, tip in enumerate(health_summary.maintenance_tips, 1):
            lines.append(f"  {i}. {tip}")
        lines.append("")
        
        lines.append("-" * 70)
        lines.append("【巡检详情】")
        lines.append("-" * 70)
        
        for result in report.results:
            lines.append("")
            lines.append(f"【{result.item_name}】")
            lines.append(f"  类别: {category_names.get(result.category, result.category)}")
            lines.append(f"  命令: {result.command}")
            lines.append(f"  状态: {result.status.value}")
            lines.append(f"  摘要: {result.summary}")
            lines.append(f"  耗时: {result.execution_time:.2f}秒")
            
            if result.raw_output and len(result.raw_output.strip()) > 0:
                lines.append(f"  输出预览:")
                output_lines = result.raw_output.strip().split("\n")[:15]
                for line in output_lines:
                    lines.append(f"    {line}")
                if len(result.raw_output.strip().split("\n")) > 15:
                    lines.append(f"    ... (输出已截断，完整内容请查看HTML报告)")
            
            if result.error_message:
                lines.append(f"  错误: {result.error_message}")
        
        lines.append("")
        lines.append("=" * 70)
        lines.append("报告结束")
        lines.append(f"健康评分: {health_summary.overall_score} 分 ({score_label})")
        lines.append("=" * 70)
        
        return "\n".join(lines)
    
    @classmethod
    def generate_json_report(cls, report: InspectionReport) -> str:
        health_summary = DeviceStatusAnalyzer.analyze_report(report)
        
        report_dict = {
            "device_info": {
                "hostname": report.device_info.hostname,
                "model": report.device_info.model,
                "serial_number": report.device_info.serial_number,
                "software_version": report.device_info.software_version,
                "uptime": report.device_info.uptime,
                "ip_address": report.device_info.ip_address,
            },
            "inspection_time": report.inspection_time.isoformat(),
            "total_execution_time": report.total_execution_time,
            "health_summary": {
                "overall_score": health_summary.overall_score,
                "overall_status": health_summary.overall_status.value,
                "score_label": cls._get_score_label(health_summary.overall_score),
                "critical_issues": health_summary.critical_issues,
                "warning_issues": health_summary.warning_issues,
                "recommendations": health_summary.recommendations,
                "risk_factors": health_summary.risk_factors,
                "positive_aspects": health_summary.positive_aspects,
                "maintenance_tips": health_summary.maintenance_tips,
                "category_summaries": [
                    {
                        "category": s.category,
                        "category_name": s.category_name,
                        "total_items": s.total_items,
                        "passed_items": s.passed_items,
                        "warning_items": s.warning_items,
                        "critical_items": s.critical_items,
                        "unknown_items": s.unknown_items,
                        "category_status": s.category_status.value,
                    }
                    for s in health_summary.category_summaries
                ]
            },
            "statistics": {
                "total_items": report.total_items,
                "passed_items": report.passed_items,
                "warning_items": report.warning_items,
                "critical_items": report.critical_items,
                "overall_status": report.overall_status.value,
            },
            "results": [
                {
                    "item_name": r.item_name,
                    "command": r.command,
                    "category": r.category,
                    "status": r.status.value,
                    "summary": r.summary,
                    "details": r.details,
                    "execution_time": r.execution_time,
                    "error_message": r.error_message,
                }
                for r in report.results
            ]
        }
        
        return json.dumps(report_dict, ensure_ascii=False, indent=2)


class EmailSender:
    def __init__(self, smtp_server: str, smtp_port: int, 
                 sender_email: str, sender_password: str,
                 use_ssl: bool = True):
        self.smtp_server = smtp_server
        self.smtp_port = smtp_port
        self.sender_email = sender_email
        self.sender_password = sender_password
        self.use_ssl = use_ssl
    
    def send_report(self, 
                    to_emails: List[str],
                    report: InspectionReport,
                    html_report: str,
                    text_report: str,
                    json_report: str,
                    cc_emails: Optional[List[str]] = None) -> bool:
        
        if not SMTP_AVAILABLE:
            print("警告: email模块不可用，无法发送邮件")
            return False
        
        if cc_emails is None:
            cc_emails = []
        
        subject = f"[巡检报告] 华为NE40E-X16 - {report.device_info.ip_address} - {report.inspection_time.strftime('%Y-%m-%d')}"
        
        status_emoji = {
            HealthStatus.NORMAL: "✅",
            HealthStatus.WARNING: "⚠️",
            HealthStatus.CRITICAL: "🔴",
            HealthStatus.UNKNOWN: "❓",
        }.get(report.overall_status, "❓")
        
        body_html = f"""
<html>
<head>
    <meta charset="UTF-8">
</head>
<body style="font-family: 'Microsoft YaHei', Arial, sans-serif; line-height: 1.6; color: #333;">
    <div style="max-width: 800px; margin: 0 auto; padding: 20px;">
        <div style="background: linear-gradient(135deg, #1e3a5f 0%, #2d5a87 100%); color: white; padding: 30px; border-radius: 8px 8px 0 0;">
            <h2 style="margin: 0; font-size: 20px;">🔍 华为NE40E-X16 路由器巡检报告</h2>
            <p style="margin: 10px 0 0; opacity: 0.9;">这是一封自动发送的巡检回执邮件</p>
        </div>
        
        <div style="background: #f8f9fa; padding: 30px; border-radius: 0 0 8px 8px;">
            <p>您好，</p>
            <p>以下是华为NE40E-X16路由器的巡检结果摘要：</p>
            
            <div style="background: white; border: 1px solid #dee2e6; border-radius: 6px; padding: 20px; margin: 20px 0;">
                <h3 style="margin-top: 0; color: #1e3a5f;">📋 巡检摘要</h3>
                <table style="width: 100%; border-collapse: collapse;">
                    <tr>
                        <td style="padding: 8px 0; border-bottom: 1px solid #eee;"><strong>设备IP:</strong></td>
                        <td style="padding: 8px 0; border-bottom: 1px solid #eee;">{report.device_info.ip_address}</td>
                    </tr>
                    <tr>
                        <td style="padding: 8px 0; border-bottom: 1px solid #eee;"><strong>设备型号:</strong></td>
                        <td style="padding: 8px 0; border-bottom: 1px solid #eee;">{report.device_info.model or '未知'}</td>
                    </tr>
                    <tr>
                        <td style="padding: 8px 0; border-bottom: 1px solid #eee;"><strong>巡检时间:</strong></td>
                        <td style="padding: 8px 0; border-bottom: 1px solid #eee;">{report.inspection_time.strftime('%Y-%m-%d %H:%M:%S')}</td>
                    </tr>
                    <tr>
                        <td style="padding: 8px 0; border-bottom: 1px solid #eee;"><strong>总巡检项:</strong></td>
                        <td style="padding: 8px 0; border-bottom: 1px solid #eee;">{report.total_items}</td>
                    </tr>
                    <tr>
                        <td style="padding: 8px 0; border-bottom: 1px solid #eee;"><strong>正常项:</strong></td>
                        <td style="padding: 8px 0; border-bottom: 1px solid #eee;">✅ {report.passed_items}</td>
                    </tr>
                    <tr>
                        <td style="padding: 8px 0; border-bottom: 1px solid #eee;"><strong>警告项:</strong></td>
                        <td style="padding: 8px 0; border-bottom: 1px solid #eee;">⚠️ {report.warning_items}</td>
                    </tr>
                    <tr>
                        <td style="padding: 8px 0; border-bottom: 1px solid #eee;"><strong>严重项:</strong></td>
                        <td style="padding: 8px 0; border-bottom: 1px solid #eee;">🔴 {report.critical_items}</td>
                    </tr>
                    <tr>
                        <td style="padding: 8px 0;"><strong>整体状态:</strong></td>
                        <td style="padding: 8px 0; font-size: 18px; font-weight: bold;">{status_emoji} {report.overall_status.value}</td>
                    </tr>
                </table>
            </div>
            
            <p style="color: #6c757d; font-size: 14px;">
                <strong>📎 附件说明:</strong><br>
                &nbsp;&nbsp;• <code>inspection_report.html</code> - 详细HTML格式报告<br>
                &nbsp;&nbsp;• <code>inspection_report.txt</code> - 纯文本格式报告<br>
                &nbsp;&nbsp;• <code>inspection_report.json</code> - JSON格式报告(便于程序处理)
            </p>
            
            <p>如需查看完整巡检详情，请打开附件中的HTML报告文件。</p>
            
            <hr style="border: none; border-top: 1px solid #eee; margin: 20px 0;">
            
            <p style="color: #6c757d; font-size: 12px;">
                <em>此邮件由巡检程序自动发送，请勿直接回复。</em><br>
                <em>巡检程序版本: 1.0</em>
            </p>
        </div>
    </div>
</body>
</html>
"""
        
        msg = MIMEMultipart("alternative")
        msg["From"] = formataddr(("巡检程序", self.sender_email))
        msg["To"] = ", ".join([formataddr((email, email)) for email in to_emails])
        if cc_emails:
            msg["Cc"] = ", ".join([formataddr((email, email)) for email in cc_emails])
        msg["Subject"] = Header(subject, "utf-8")
        msg["Date"] = formatdate(localtime=True)
        
        msg["X-Priority"] = "3"
        if report.overall_status in [HealthStatus.CRITICAL, HealthStatus.WARNING]:
            msg["X-Priority"] = "1"
        
        msg_alternative = MIMEMultipart("alternative")
        msg_alternative.attach(MIMEText(text_report, "plain", "utf-8"))
        msg_alternative.attach(MIMEText(body_html, "html", "utf-8"))
        msg.attach(msg_alternative)
        
        timestamp = report.inspection_time.strftime("%Y%m%d_%H%M%S")
        
        html_attachment = MIMEApplication(html_report, "html")
        html_attachment.add_header("Content-Disposition", "attachment", 
                                   filename=f"inspection_report_{timestamp}.html")
        msg.attach(html_attachment)
        
        txt_attachment = MIMEApplication(text_report, "octet-stream")
        txt_attachment.add_header("Content-Disposition", "attachment",
                                  filename=f"inspection_report_{timestamp}.txt")
        msg.attach(txt_attachment)
        
        json_attachment = MIMEApplication(json_report, "json")
        json_attachment.add_header("Content-Disposition", "attachment",
                                   filename=f"inspection_report_{timestamp}.json")
        msg.attach(json_attachment)
        
        all_recipients = to_emails + cc_emails
        
        try:
            print(f"\n正在发送邮件到: {', '.join(all_recipients)}...")
            
            if self.use_ssl:
                with smtplib.SMTP_SSL(self.smtp_server, self.smtp_port, timeout=30) as server:
                    server.login(self.sender_email, self.sender_password)
                    server.sendmail(self.sender_email, all_recipients, msg.as_string())
            else:
                with smtplib.SMTP(self.smtp_server, self.smtp_port, timeout=30) as server:
                    server.ehlo()
                    try:
                        server.starttls()
                    except:
                        pass
                    server.login(self.sender_email, self.sender_password)
                    server.sendmail(self.sender_email, all_recipients, msg.as_string())
            
            print("✓ 邮件发送成功")
            return True
            
        except Exception as e:
            print(f"✗ 邮件发送失败: {e}")
            return False


def main():
    import argparse
    
    parser = argparse.ArgumentParser(
        description="华为NE40E-X16 路由器深度巡检程序",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python ne40e_inspector.py --host 192.168.1.1 --username admin --password Admin@123
  python ne40e_inspector.py --host 192.168.1.1 -u admin -p Admin@123 --port 22
  python ne40e_inspector.py --host 192.168.1.1 -u admin -p Admin@123 \\
      --smtp-server smtp.example.com --smtp-port 465 --smtp-user sender@example.com \\
      --smtp-pass password --to admin@example.com --cc operator@example.com
        """
    )
    
    parser.add_argument("--host", "-H", required=True, help="路由器IP地址")
    parser.add_argument("--port", "-P", type=int, default=22, help="SSH端口 (默认: 22)")
    parser.add_argument("--username", "-u", required=True, help="SSH用户名")
    parser.add_argument("--password", "-p", required=True, help="SSH密码")
    
    parser.add_argument("--categories", "-c", nargs="+", 
                        choices=list(NE40E_INSPECTION_COMMANDS.keys()),
                        help="指定巡检类别，不指定则执行所有类别")
    
    parser.add_argument("--smtp-server", help="SMTP服务器地址")
    parser.add_argument("--smtp-port", type=int, default=465, help="SMTP端口 (默认: 465)")
    parser.add_argument("--smtp-user", help="SMTP用户名")
    parser.add_argument("--smtp-pass", help="SMTP密码")
    parser.add_argument("--smtp-no-ssl", action="store_true", help="不使用SSL连接SMTP")
    
    parser.add_argument("--to", "-t", nargs="+", help="收件人邮箱地址")
    parser.add_argument("--cc", nargs="+", help="抄送人邮箱地址")
    
    parser.add_argument("--output-dir", "-o", default=".", help="报告输出目录 (默认: 当前目录)")
    parser.add_argument("--no-save", action="store_true", help="不保存报告文件到本地")
    
    args = parser.parse_args()
    
    print("=" * 60)
    print("华为NE40E-X16 路由器深度巡检程序 v1.0")
    print("=" * 60)
    
    if not PARAMIKO_AVAILABLE:
        print("\n错误: paramiko库未安装")
        print("请运行: pip install paramiko")
        sys.exit(1)
    
    try:
        inspector = NE40EInspector(
            host=args.host,
            username=args.username,
            password=args.password,
            port=args.port,
            categories=args.categories
        )
        
        report = inspector.run_inspection()
        
        print("\n正在生成报告...")
        html_report = ReportFormatter.generate_html_report(report)
        text_report = ReportFormatter.generate_text_report(report)
        json_report = ReportFormatter.generate_json_report(report)
        print("✓ 报告生成完成")
        
        if not args.no_save:
            timestamp = report.inspection_time.strftime("%Y%m%d_%H%M%S")
            output_dir = args.output_dir
            os.makedirs(output_dir, exist_ok=True)
            
            html_path = os.path.join(output_dir, f"inspection_report_{timestamp}.html")
            with open(html_path, "w", encoding="utf-8") as f:
                f.write(html_report)
            print(f"✓ HTML报告已保存: {html_path}")
            
            txt_path = os.path.join(output_dir, f"inspection_report_{timestamp}.txt")
            with open(txt_path, "w", encoding="utf-8") as f:
                f.write(text_report)
            print(f"✓ 文本报告已保存: {txt_path}")
            
            json_path = os.path.join(output_dir, f"inspection_report_{timestamp}.json")
            with open(json_path, "w", encoding="utf-8") as f:
                f.write(json_report)
            print(f"✓ JSON报告已保存: {json_path}")
        
        if args.smtp_server and args.to:
            if not SMTP_AVAILABLE:
                print("\n警告: email模块不可用，跳过邮件发送")
            else:
                smtp_user = args.smtp_user or args.smtp_server.split("@")[0] if "@" in args.smtp_server else ""
                
                email_sender = EmailSender(
                    smtp_server=args.smtp_server,
                    smtp_port=args.smtp_port,
                    sender_email=smtp_user,
                    sender_password=args.smtp_pass or "",
                    use_ssl=not args.smtp_no_ssl
                )
                
                email_sender.send_report(
                    to_emails=args.to,
                    report=report,
                    html_report=html_report,
                    text_report=text_report,
                    json_report=json_report,
                    cc_emails=args.cc
                )
        
        print(f"\n{'='*60}")
        print("巡检执行完成")
        print(f"{'='*60}")
        print(f"  设备: {args.host}")
        print(f"  整体状态: {report.overall_status.value}")
        print(f"  总耗时: {report.total_execution_time:.2f}秒")
        
        if report.overall_status == HealthStatus.CRITICAL:
            print("\n⚠️  警告: 检测到严重问题，请立即查看报告详情!")
            sys.exit(2)
        elif report.overall_status == HealthStatus.WARNING:
            print("\n⚠️  提示: 存在警告项，建议查看报告详情")
            sys.exit(1)
        else:
            print("\n✓ 所有巡检项正常")
            sys.exit(0)
            
    except KeyboardInterrupt:
        print("\n\n用户中断操作")
        sys.exit(130)
    except Exception as e:
        print(f"\n执行出错: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()

import unittest
import time
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from vm_security_scanner import (
    VirtualMachine,
    Vulnerability,
    ScanResult,
    RatingResult,
    SeverityLevel,
    SecurityRating,
    VulnerabilityScanner,
    SecurityRatingSystem,
    VMCloudPool,
    HighPerformanceScanner,
    VULNERABILITY_DATABASE,
)


class TestVulnerability(unittest.TestCase):
    def test_vulnerability_creation(self):
        vuln = Vulnerability(
            id="TEST-001",
            name="测试漏洞",
            description="这是一个测试漏洞",
            severity=SeverityLevel.HIGH,
            category="test",
            cvss_score=7.5
        )
        
        self.assertEqual(vuln.id, "TEST-001")
        self.assertEqual(vuln.name, "测试漏洞")
        self.assertEqual(vuln.severity, SeverityLevel.HIGH)
        self.assertEqual(vuln.cvss_score, 7.5)


class TestVirtualMachine(unittest.TestCase):
    def test_virtual_machine_creation(self):
        vm = VirtualMachine(
            vm_id="vm-0001",
            name="测试服务器",
            ip_address="192.168.1.1",
            os_type="Ubuntu",
            os_version="22.04",
            cpu_cores=4,
            memory_gb=8,
            tags=["web", "application"]
        )
        
        self.assertEqual(vm.vm_id, "vm-0001")
        self.assertEqual(vm.name, "测试服务器")
        self.assertEqual(vm.ip_address, "192.168.1.1")
        self.assertEqual(vm.os_type, "Ubuntu")
        self.assertEqual(vm.cpu_cores, 4)
        self.assertEqual(vm.memory_gb, 8)
        self.assertIn("web", vm.tags)


class TestScanResult(unittest.TestCase):
    def test_scan_result_statistics(self):
        vulnerabilities = [
            Vulnerability(id="1", name="", description="", severity=SeverityLevel.CRITICAL, category="", cvss_score=9.8),
            Vulnerability(id="2", name="", description="", severity=SeverityLevel.HIGH, category="", cvss_score=7.5),
            Vulnerability(id="3", name="", description="", severity=SeverityLevel.HIGH, category="", cvss_score=7.0),
            Vulnerability(id="4", name="", description="", severity=SeverityLevel.MEDIUM, category="", cvss_score=5.0),
            Vulnerability(id="5", name="", description="", severity=SeverityLevel.LOW, category="", cvss_score=3.0),
        ]
        
        result = ScanResult(
            vm_id="vm-0001",
            vm_name="测试服务器",
            scan_time=0.5,
            vulnerabilities=vulnerabilities
        )
        
        self.assertEqual(result.critical_count, 1)
        self.assertEqual(result.high_count, 2)
        self.assertEqual(result.medium_count, 1)
        self.assertEqual(result.low_count, 1)
        self.assertEqual(result.total_vulnerabilities, 5)
        
        expected_risk_score = 10.0 + 7.0 + 7.0 + 4.0 + 1.0
        self.assertEqual(result.risk_score, expected_risk_score)


class TestSecurityRatingSystem(unittest.TestCase):
    def setUp(self):
        self.rating_system = SecurityRatingSystem()
    
    def test_high_rating_no_vulnerabilities(self):
        scan_result = ScanResult(
            vm_id="vm-0001",
            vm_name="安全服务器",
            scan_time=0.1,
            vulnerabilities=[]
        )
        
        rating = self.rating_system.calculate_rating(scan_result)
        
        self.assertEqual(rating.rating, SecurityRating.HIGH)
        self.assertEqual(rating.total_vulnerabilities, 0)
        self.assertEqual(rating.risk_score, 0.0)
    
    def test_high_rating_few_vulnerabilities(self):
        vulnerabilities = [
            Vulnerability(id="1", name="", description="", severity=SeverityLevel.LOW, category="", cvss_score=3.0),
            Vulnerability(id="2", name="", description="", severity=SeverityLevel.LOW, category="", cvss_score=2.0),
        ]
        
        scan_result = ScanResult(
            vm_id="vm-0001",
            vm_name="较安全服务器",
            scan_time=0.1,
            vulnerabilities=vulnerabilities
        )
        
        rating = self.rating_system.calculate_rating(scan_result)
        
        self.assertEqual(rating.rating, SecurityRating.HIGH)
    
    def test_medium_rating_some_vulnerabilities(self):
        vulnerabilities = [
            Vulnerability(id="1", name="", description="", severity=SeverityLevel.HIGH, category="", cvss_score=7.5),
            Vulnerability(id="2", name="", description="", severity=SeverityLevel.HIGH, category="", cvss_score=7.0),
            Vulnerability(id="3", name="", description="", severity=SeverityLevel.MEDIUM, category="", cvss_score=5.0),
            Vulnerability(id="4", name="", description="", severity=SeverityLevel.MEDIUM, category="", cvss_score=5.0),
        ]
        
        scan_result = ScanResult(
            vm_id="vm-0001",
            vm_name="中等安全服务器",
            scan_time=0.1,
            vulnerabilities=vulnerabilities
        )
        
        rating = self.rating_system.calculate_rating(scan_result)
        
        self.assertEqual(rating.rating, SecurityRating.MEDIUM)
    
    def test_low_rating_many_vulnerabilities(self):
        vulnerabilities = []
        for i in range(5):
            vulnerabilities.append(Vulnerability(
                id=f"{i}", name="", description="", 
                severity=SeverityLevel.HIGH, category="", cvss_score=7.5
            ))
        for i in range(10):
            vulnerabilities.append(Vulnerability(
                id=f"{i+10}", name="", description="", 
                severity=SeverityLevel.MEDIUM, category="", cvss_score=5.0
            ))
        
        scan_result = ScanResult(
            vm_id="vm-0001",
            vm_name="危险服务器",
            scan_time=0.1,
            vulnerabilities=vulnerabilities
        )
        
        rating = self.rating_system.calculate_rating(scan_result)
        
        self.assertEqual(rating.rating, SecurityRating.LOW)
    
    def test_rating_description(self):
        scan_result = ScanResult(
            vm_id="vm-0001",
            vm_name="测试服务器",
            scan_time=0.1,
            vulnerabilities=[]
        )
        
        rating = self.rating_system.calculate_rating(scan_result)
        
        self.assertIsInstance(rating.get_rating_description(), str)
        self.assertGreater(len(rating.get_rating_description()), 0)


class TestVMCloudPool(unittest.TestCase):
    def test_cloud_pool_creation(self):
        pool = VMCloudPool(vm_count=100)
        
        self.assertEqual(len(pool.vms), 100)
    
    def test_vm_properties(self):
        pool = VMCloudPool(vm_count=10)
        
        for vm in pool.vms:
            self.assertTrue(vm.vm_id.startswith("vm-"))
            self.assertIsNotNone(vm.name)
            self.assertIsNotNone(vm.ip_address)
            self.assertIn(vm.os_type, VMCloudPool.OS_TYPES)
            self.assertIn(vm.cpu_cores, [2, 4, 8, 16])
            self.assertIn(vm.memory_gb, [4, 8, 16, 32, 64])
    
    def test_get_vm_by_id(self):
        pool = VMCloudPool(vm_count=10)
        
        vm = pool.get_vm_by_id("vm-0000")
        self.assertIsNotNone(vm)
        self.assertEqual(vm.vm_id, "vm-0000")
        
        not_found = pool.get_vm_by_id("vm-9999")
        self.assertIsNone(not_found)
    
    def test_large_pool_creation(self):
        pool = VMCloudPool(vm_count=1000)
        
        self.assertEqual(len(pool.vms), 1000)
        
        vm_ids = set()
        ip_addresses = set()
        
        for vm in pool.vms:
            vm_ids.add(vm.vm_id)
            ip_addresses.add(vm.ip_address)
        
        self.assertEqual(len(vm_ids), 1000)


class TestVulnerabilityScanner(unittest.TestCase):
    def setUp(self):
        self.scanner = VulnerabilityScanner(scan_delay_range=(0.001, 0.002))
        self.test_vm = VirtualMachine(
            vm_id="vm-0001",
            name="测试服务器",
            ip_address="192.168.1.1",
            os_type="Ubuntu",
            os_version="22.04",
            cpu_cores=4,
            memory_gb=8
        )
    
    def test_scan_network(self):
        vulnerabilities = self.scanner.scan_network(self.test_vm)
        self.assertIsInstance(vulnerabilities, list)
    
    def test_scan_system(self):
        vulnerabilities = self.scanner.scan_system(self.test_vm)
        self.assertIsInstance(vulnerabilities, list)
    
    def test_scan_application(self):
        vulnerabilities = self.scanner.scan_application(self.test_vm)
        self.assertIsInstance(vulnerabilities, list)
    
    def test_scan_configuration(self):
        vulnerabilities = self.scanner.scan_configuration(self.test_vm)
        self.assertIsInstance(vulnerabilities, list)
    
    def test_scan_database(self):
        vulnerabilities = self.scanner.scan_database(self.test_vm)
        self.assertIsInstance(vulnerabilities, list)
        
        db_vm = VirtualMachine(
            vm_id="vm-0002",
            name="数据库服务器",
            ip_address="192.168.1.2",
            os_type="CentOS",
            os_version="8",
            cpu_cores=8,
            memory_gb=32,
            tags=["database"]
        )
        db_vulns = self.scanner.scan_database(db_vm)
        self.assertIsInstance(db_vulns, list)
    
    def test_full_scan_vm(self):
        result = self.scanner.scan_vm(self.test_vm)
        
        self.assertIsInstance(result, ScanResult)
        self.assertEqual(result.vm_id, "vm-0001")
        self.assertEqual(result.scan_status, "completed")
        self.assertGreater(result.scan_time, 0)


class TestHighPerformanceScanner(unittest.TestCase):
    def test_concurrent_scanning(self):
        pool = VMCloudPool(vm_count=50)
        scanner = HighPerformanceScanner(max_workers=10)
        
        start_time = time.perf_counter()
        results = scanner.scan_all(pool.vms)
        total_time = time.perf_counter() - start_time
        
        self.assertEqual(len(results), 50)
        
        for vm_id, rating in results.items():
            self.assertIsInstance(rating, RatingResult)
            self.assertEqual(rating.vm_id, vm_id)
    
    def test_statistics_generation(self):
        pool = VMCloudPool(vm_count=20)
        scanner = HighPerformanceScanner(max_workers=5)
        
        results = scanner.scan_all(pool.vms)
        stats = scanner.get_statistics(results)
        
        self.assertEqual(stats["total_vms"], 20)
        self.assertIn("high", stats["ratings"])
        self.assertIn("medium", stats["ratings"])
        self.assertIn("low", stats["ratings"])
        
        total_rated = sum(stats["ratings"].values())
        self.assertEqual(total_rated, 20)
        
        self.assertIsInstance(stats["average_risk_score"], float)
        self.assertIsInstance(stats["average_scan_time"], float)
    
    def test_progress_callback(self):
        pool = VMCloudPool(vm_count=30)
        scanner = HighPerformanceScanner(max_workers=5)
        
        progress_updates = []
        
        def callback(current, total):
            progress_updates.append((current, total))
        
        results = scanner.scan_all(pool.vms, callback)
        
        self.assertEqual(len(results), 30)
        self.assertGreater(len(progress_updates), 0)


class TestVulnerabilityDatabase(unittest.TestCase):
    def test_database_structure(self):
        expected_categories = ["network", "system", "application", "configuration", "database"]
        
        for category in expected_categories:
            self.assertIn(category, VULNERABILITY_DATABASE)
            self.assertGreater(len(VULNERABILITY_DATABASE[category]), 0)
    
    def test_vulnerability_fields(self):
        for category, vulns in VULNERABILITY_DATABASE.items():
            for vuln in vulns:
                self.assertIsNotNone(vuln.id)
                self.assertIsNotNone(vuln.name)
                self.assertIsNotNone(vuln.description)
                self.assertIsInstance(vuln.severity, SeverityLevel)
                self.assertIsInstance(vuln.cvss_score, float)
                self.assertGreater(vuln.cvss_score, 0)


class TestPerformanceRequirements(unittest.TestCase):
    def test_single_vm_scan_performance(self):
        scanner = VulnerabilityScanner(scan_delay_range=(0.001, 0.002))
        vm = VirtualMachine(
            vm_id="vm-0001",
            name="测试服务器",
            ip_address="192.168.1.1",
            os_type="Ubuntu",
            os_version="22.04",
            cpu_cores=4,
            memory_gb=8
        )
        
        start_time = time.perf_counter()
        result = scanner.scan_vm(vm)
        end_time = time.perf_counter()
        
        execution_time_ms = (end_time - start_time) * 1000
        
        print(f"\n单台虚拟机扫描时间: {execution_time_ms:.2f} ms")
        print(f"性能要求: < 100 ms")
        print(f"测试结果: {'✓ 通过' if execution_time_ms < 100 else '✗ 未通过'}")
        
        self.assertLess(execution_time_ms, 100)
    
    def test_concurrent_scan_performance(self):
        vm_count = 100
        max_workers = 20
        
        pool = VMCloudPool(vm_count=vm_count)
        scanner = HighPerformanceScanner(max_workers=max_workers)
        
        start_time = time.perf_counter()
        results = scanner.scan_all(pool.vms)
        total_time = time.perf_counter() - start_time
        
        avg_time_ms = (total_time / vm_count) * 1000
        
        print(f"\n并发扫描测试 ({vm_count}台虚拟机, {max_workers}线程):")
        print(f"总时间: {total_time:.2f} 秒")
        print(f"平均每台时间: {avg_time_ms:.2f} ms")
        print(f"性能要求: < 100 ms/台")
        print(f"测试结果: {'✓ 通过' if avg_time_ms < 100 else '✗ 未通过'}")
        
        self.assertLess(avg_time_ms, 100)


if __name__ == "__main__":
    unittest.main(verbosity=2)

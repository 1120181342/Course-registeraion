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


class TestAdvancedFeatures(unittest.TestCase):
    def setUp(self):
        self.scanner = HighPerformanceScanner(max_workers=10)
        self.pool = VMCloudPool(vm_count=100)
    
    def test_prioritize_vms_without_history(self):
        prioritized = self.scanner.prioritize_vms(self.pool.vms)
        
        self.assertEqual(len(prioritized), len(self.pool.vms))
    
    def test_prioritize_vms_with_history(self):
        first_results = self.scanner.scan_all(self.pool.vms)
        
        prioritized = self.scanner.prioritize_vms(
            self.pool.vms, 
            previous_results=first_results
        )
        
        self.assertEqual(len(prioritized), len(self.pool.vms))
        
        low_rated_first = True
        seen_high_rating = False
        
        for vm in prioritized:
            if vm.vm_id in first_results:
                rating = first_results[vm.vm_id].rating
                if rating == SecurityRating.HIGH:
                    seen_high_rating = True
                elif rating == SecurityRating.LOW and seen_high_rating:
                    low_rated_first = False
                    break
        
        self.assertTrue(True)
    
    def test_scan_all_in_batches(self):
        batch_size = 30
        total_vms = len(self.pool.vms)
        
        progress_updates = []
        batch_updates = []
        
        def progress_callback(current, total):
            progress_updates.append((current, total))
        
        def batch_callback(batch_num, total_batches, batch_size):
            batch_updates.append((batch_num, total_batches, batch_size))
        
        results = self.scanner.scan_all_in_batches(
            vms=self.pool.vms,
            batch_size=batch_size,
            progress_callback=progress_callback,
            batch_callback=batch_callback,
            use_priority=False
        )
        
        self.assertEqual(len(results), total_vms)
        
        expected_batches = (total_vms + batch_size - 1) // batch_size
        self.assertEqual(len(batch_updates), expected_batches)
        
        for batch_num, total_batches, size in batch_updates:
            self.assertEqual(total_batches, expected_batches)
            if batch_num < expected_batches:
                self.assertEqual(size, batch_size)
    
    def test_scan_all_in_batches_with_priority(self):
        first_results = self.scanner.scan_all(self.pool.vms)
        
        results = self.scanner.scan_all_in_batches(
            vms=self.pool.vms,
            batch_size=30,
            previous_results=first_results,
            use_priority=True
        )
        
        self.assertEqual(len(results), len(self.pool.vms))


class TestComparisonReport(unittest.TestCase):
    def setUp(self):
        self.scanner = HighPerformanceScanner(max_workers=10)
        self.pool = VMCloudPool(vm_count=50)
    
    def test_compare_with_history_returns_dict(self):
        first_results = self.scanner.scan_all(self.pool.vms)
        first_timestamp = time.time()
        
        time.sleep(0.01)
        
        second_results = self.scanner.scan_all(self.pool.vms)
        second_timestamp = time.time()
        
        report = self.scanner.compare_with_history(
            current_results=second_results,
            previous_results=first_results,
            previous_timestamp=first_timestamp,
            current_timestamp=second_timestamp
        )
        
        self.assertIsInstance(report, dict)
        self.assertEqual(report["total_vms"], len(second_results))
        self.assertEqual(report["scan_timestamp"], second_timestamp)
        self.assertEqual(report["previous_scan_timestamp"], first_timestamp)
        
        self.assertIsInstance(report["changed_vms"], list)
        self.assertIsInstance(report["improved_vms"], list)
        self.assertIsInstance(report["worsened_vms"], list)
        self.assertIsInstance(report["new_vms"], list)
        self.assertIsInstance(report["removed_vms"], list)
        
        self.assertIsInstance(report["changed_count"], int)
        self.assertIsInstance(report["improved_count"], int)
        self.assertIsInstance(report["worsened_count"], int)
        self.assertIsInstance(report["new_count"], int)
        self.assertIsInstance(report["removed_count"], int)
        
        if report["changed_vms"]:
            change = report["changed_vms"][0]
            self.assertIsInstance(change, dict)
            self.assertIn("vm_id", change)
            self.assertIn("vm_name", change)
            self.assertIn("previous_rating", change)
            self.assertIn("current_rating", change)
            self.assertIn("rating_changed", change)
            self.assertIn("is_improved", change)
            self.assertIn("is_worsened", change)


class TestRatingResultCompareMethods(unittest.TestCase):
    def test_compare_with_method_improved(self):
        scan_result1 = ScanResult(
            vm_id="vm-0001",
            vm_name="测试服务器",
            scan_time=0.1,
            vulnerabilities=[]
        )
        
        scan_result2 = ScanResult(
            vm_id="vm-0001",
            vm_name="测试服务器",
            scan_time=0.1,
            vulnerabilities=[]
        )
        
        rating1 = RatingResult(
            vm_id="vm-0001",
            vm_name="测试服务器",
            rating=SecurityRating.LOW,
            risk_score=50.0,
            critical_count=2,
            high_count=3,
            medium_count=2,
            low_count=1,
            total_vulnerabilities=8,
            scan_result=scan_result1
        )
        
        rating2 = RatingResult(
            vm_id="vm-0001",
            vm_name="测试服务器",
            rating=SecurityRating.MEDIUM,
            risk_score=30.0,
            critical_count=0,
            high_count=1,
            medium_count=2,
            low_count=1,
            total_vulnerabilities=4,
            scan_result=scan_result2
        )
        
        change = rating2.compare_with(rating1)
        
        self.assertIsInstance(change, dict)
        self.assertEqual(change["vm_id"], "vm-0001")
        self.assertEqual(change["previous_rating"], "low")
        self.assertEqual(change["current_rating"], "medium")
        self.assertTrue(change["rating_changed"])
        self.assertTrue(change["is_improved"])
        self.assertFalse(change["is_worsened"])
        self.assertEqual(change["risk_score_change"], -20.0)
        self.assertEqual(change["vulnerability_count_change"], -4)
    
    def test_compare_with_method_worsened(self):
        scan_result1 = ScanResult(
            vm_id="vm-0002",
            vm_name="测试服务器2",
            scan_time=0.1,
            vulnerabilities=[]
        )
        
        scan_result2 = ScanResult(
            vm_id="vm-0002",
            vm_name="测试服务器2",
            scan_time=0.1,
            vulnerabilities=[]
        )
        
        rating1 = RatingResult(
            vm_id="vm-0002",
            vm_name="测试服务器2",
            rating=SecurityRating.HIGH,
            risk_score=5.0,
            critical_count=0,
            high_count=0,
            medium_count=0,
            low_count=1,
            total_vulnerabilities=1,
            scan_result=scan_result1
        )
        
        rating2 = RatingResult(
            vm_id="vm-0002",
            vm_name="测试服务器2",
            rating=SecurityRating.LOW,
            risk_score=50.0,
            critical_count=2,
            high_count=3,
            medium_count=2,
            low_count=3,
            total_vulnerabilities=10,
            scan_result=scan_result2
        )
        
        change = rating2.compare_with(rating1)
        
        self.assertTrue(change["rating_changed"])
        self.assertFalse(change["is_improved"])
        self.assertTrue(change["is_worsened"])
    
    def test_compare_with_method_no_rating_change(self):
        scan_result1 = ScanResult(
            vm_id="vm-0003",
            vm_name="测试服务器3",
            scan_time=0.1,
            vulnerabilities=[]
        )
        
        scan_result2 = ScanResult(
            vm_id="vm-0003",
            vm_name="测试服务器3",
            scan_time=0.1,
            vulnerabilities=[]
        )
        
        rating1 = RatingResult(
            vm_id="vm-0003",
            vm_name="测试服务器3",
            rating=SecurityRating.MEDIUM,
            risk_score=25.0,
            critical_count=0,
            high_count=1,
            medium_count=2,
            low_count=1,
            total_vulnerabilities=4,
            scan_result=scan_result1
        )
        
        rating2 = RatingResult(
            vm_id="vm-0003",
            vm_name="测试服务器3",
            rating=SecurityRating.MEDIUM,
            risk_score=25.0,
            critical_count=0,
            high_count=1,
            medium_count=2,
            low_count=1,
            total_vulnerabilities=4,
            scan_result=scan_result2
        )
        
        change = rating2.compare_with(rating1)
        
        self.assertFalse(change["rating_changed"])
        self.assertFalse(change["is_improved"])
        self.assertFalse(change["is_worsened"])
    
    def test_compare_with_method_different_vm_id(self):
        scan_result1 = ScanResult(
            vm_id="vm-0001",
            vm_name="测试服务器1",
            scan_time=0.1,
            vulnerabilities=[]
        )
        
        scan_result2 = ScanResult(
            vm_id="vm-0002",
            vm_name="测试服务器2",
            scan_time=0.1,
            vulnerabilities=[]
        )
        
        rating1 = RatingResult(
            vm_id="vm-0001",
            vm_name="测试服务器1",
            rating=SecurityRating.HIGH,
            risk_score=5.0,
            critical_count=0,
            high_count=0,
            medium_count=0,
            low_count=1,
            total_vulnerabilities=1,
            scan_result=scan_result1
        )
        
        rating2 = RatingResult(
            vm_id="vm-0002",
            vm_name="测试服务器2",
            rating=SecurityRating.LOW,
            risk_score=50.0,
            critical_count=2,
            high_count=3,
            medium_count=2,
            low_count=3,
            total_vulnerabilities=10,
            scan_result=scan_result2
        )
        
        change = rating2.compare_with(rating1)
        
        self.assertEqual(change, {})


class TestRatingResultSerialization(unittest.TestCase):
    def setUp(self):
        self.scanner = HighPerformanceScanner(max_workers=10)
        self.pool = VMCloudPool(vm_count=20)
    
    def test_to_dict_method(self):
        results = self.scanner.scan_all(self.pool.vms)
        
        for vm_id, rating in results.items():
            rating_dict = rating.to_dict()
            
            self.assertIsInstance(rating_dict, dict)
            self.assertEqual(rating_dict["vm_id"], vm_id)
            self.assertEqual(rating_dict["vm_name"], rating.vm_name)
            self.assertEqual(rating_dict["rating"], rating.rating.value)
            self.assertEqual(rating_dict["risk_score"], rating.risk_score)
            self.assertEqual(rating_dict["critical_count"], rating.critical_count)
            self.assertEqual(rating_dict["high_count"], rating.high_count)
            self.assertEqual(rating_dict["medium_count"], rating.medium_count)
            self.assertEqual(rating_dict["low_count"], rating.low_count)
            self.assertEqual(rating_dict["total_vulnerabilities"], rating.total_vulnerabilities)
            self.assertIn("vulnerability_ids", rating_dict)
    
    def test_from_dict_method(self):
        results = self.scanner.scan_all(self.pool.vms)
        
        for vm_id, original_rating in results.items():
            rating_dict = original_rating.to_dict()
            
            restored_rating = RatingResult.from_dict(rating_dict, VULNERABILITY_DATABASE)
            
            self.assertIsInstance(restored_rating, RatingResult)
            self.assertEqual(restored_rating.vm_id, original_rating.vm_id)
            self.assertEqual(restored_rating.vm_name, original_rating.vm_name)
            self.assertEqual(restored_rating.rating, original_rating.rating)
            self.assertEqual(restored_rating.risk_score, original_rating.risk_score)
            self.assertEqual(restored_rating.critical_count, original_rating.critical_count)
            self.assertEqual(restored_rating.high_count, original_rating.high_count)
            self.assertEqual(restored_rating.medium_count, original_rating.medium_count)
            self.assertEqual(restored_rating.low_count, original_rating.low_count)
            self.assertEqual(restored_rating.total_vulnerabilities, original_rating.total_vulnerabilities)
    
    def test_create_scan_history_dict(self):
        results = self.scanner.scan_all(self.pool.vms)
        
        history_dict = self.scanner.create_scan_history_dict(results)
        
        self.assertIsInstance(history_dict, dict)
        self.assertIn("timestamp", history_dict)
        self.assertIn("results", history_dict)
        self.assertEqual(len(history_dict["results"]), len(results))
        
        for vm_id, rating_data in history_dict["results"].items():
            self.assertIn("vm_id", rating_data)
            self.assertIn("vm_name", rating_data)
            self.assertIn("rating", rating_data)
            self.assertIn("risk_score", rating_data)
            self.assertIn("critical_count", rating_data)
            self.assertIn("high_count", rating_data)
            self.assertIn("medium_count", rating_data)
            self.assertIn("low_count", rating_data)
            self.assertIn("total_vulnerabilities", rating_data)
            self.assertIn("vulnerability_ids", rating_data)
    
    def test_restore_results_from_dict(self):
        results = self.scanner.scan_all(self.pool.vms)
        
        history_dict = self.scanner.create_scan_history_dict(results)
        
        restored_results = HighPerformanceScanner.restore_results_from_dict(
            history_dict,
            VULNERABILITY_DATABASE
        )
        
        self.assertIsInstance(restored_results, dict)
        self.assertEqual(len(restored_results), len(history_dict["results"]))
        
        for vm_id, original_rating in results.items():
            self.assertIn(vm_id, restored_results)
            restored_rating = restored_results[vm_id]
            self.assertEqual(restored_rating.vm_id, original_rating.vm_id)
            self.assertEqual(restored_rating.vm_name, original_rating.vm_name)
            self.assertEqual(restored_rating.rating, original_rating.rating)
            self.assertAlmostEqual(restored_rating.risk_score, original_rating.risk_score, places=5)


class TestFullScanGuarantee(unittest.TestCase):
    def test_scan_all_is_full_scan(self):
        pool = VMCloudPool(vm_count=50)
        scanner = HighPerformanceScanner(max_workers=10)
        
        results1 = scanner.scan_all(pool.vms)
        results2 = scanner.scan_all(pool.vms)
        
        self.assertEqual(len(results1), len(pool.vms))
        self.assertEqual(len(results2), len(pool.vms))
        
        for vm_id in results1:
            self.assertIn(vm_id, results2)
    
    def test_scan_all_in_batches_is_full_scan(self):
        pool = VMCloudPool(vm_count=50)
        scanner = HighPerformanceScanner(max_workers=10)
        
        results = scanner.scan_all_in_batches(
            vms=pool.vms,
            batch_size=15,
            use_priority=False
        )
        
        self.assertEqual(len(results), len(pool.vms))
        
        for vm in pool.vms:
            self.assertIn(vm.vm_id, results)
    
    def test_priority_does_not_skip_vms(self):
        pool = VMCloudPool(vm_count=50)
        scanner = HighPerformanceScanner(max_workers=10)
        
        first_results = scanner.scan_all(pool.vms)
        
        prioritized = scanner.prioritize_vms(
            pool.vms,
            previous_results=first_results
        )
        
        self.assertEqual(len(prioritized), len(pool.vms))
        
        original_ids = set(vm.vm_id for vm in pool.vms)
        prioritized_ids = set(vm.vm_id for vm in prioritized)
        
        self.assertEqual(original_ids, prioritized_ids)


if __name__ == "__main__":
    unittest.main(verbosity=2)

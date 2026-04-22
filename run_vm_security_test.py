import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from vm_security_scanner import benchmark_scanner


def main():
    print("=" * 60)
    print("云资源池虚拟机安全漏洞检测系统演示")
    print("=" * 60)
    
    print("""
【系统概述】
本系统专为大规模云资源池设计，能够高效地对虚拟机进行安全漏洞检测。

【主要功能】
1. 支持对1000台以上虚拟机进行并发安全扫描
2. 检测市面常见的5大类安全漏洞：
   - 网络安全漏洞 (SSH弱密码、开放端口、Telnet服务等)
   - 系统安全漏洞 (补丁缺失、权限配置、密码策略等)
   - 应用安全漏洞 (SQL注入、XSS、默认凭证等)
   - 配置安全漏洞 (SSH配置、防火墙、SELinux等)
   - 数据库安全漏洞 (弱密码、公开访问、权限过大等)

3. 三级安全评级系统（级别越高，漏洞越少）：
   - 高级别 (HIGH): 安全状态良好，漏洞数量很少
   - 中级别 (MEDIUM): 存在一些安全隐患，建议修复
   - 低级别 (LOW): 安全状态较差，需要立即处理

4. 高性能设计：
   - 采用ThreadPoolExecutor实现并发扫描
   - 支持50+线程并发执行
   - 单台扫描时间<100ms
   - 1000台扫描<60秒
""")
    
    print("=" * 60)
    print("开始执行演示...")
    print("=" * 60)
    
    result = benchmark_scanner(vm_count=1000, max_workers=50)
    
    print("\n" + "=" * 60)
    print("演示完成")
    print("=" * 60)
    
    print("\n【使用说明】")
    print("-" * 60)
    print("1. 初始化云资源池:")
    print("   pool = VMCloudPool(vm_count=1000)")
    print("   可指定虚拟机数量，默认1000台")
    print("")
    print("2. 创建高性能扫描器:")
    print("   scanner = HighPerformanceScanner(max_workers=50)")
    print("   可指定并发线程数，默认50线程")
    print("")
    print("3. 执行全量扫描:")
    print("   results = scanner.scan_all(pool.vms, progress_callback)")
    print("   支持进度回调函数")
    print("")
    print("4. 获取统计信息:")
    print("   stats = scanner.get_statistics(results)")
    print("   返回详细的统计数据")
    print("")
    print("5. 查看单台虚拟机结果:")
    print("   rating = results['vm-0001']")
    print("   print(rating.rating)  # 安全评级")
    print("   print(rating.risk_score)  # 风险分数")
    print("   print(rating.get_rating_description())  # 评级说明")
    print("")
    print("【性能优化建议】")
    print("-" * 60)
    print("1. 对于1000台虚拟机，建议使用max_workers=50-100")
    print("2. 扫描延迟可根据实际网络情况调整scan_delay_range")
    print("3. 可根据实际漏洞库扩展VULNERABILITY_DATABASE")
    print("4. 生产环境建议添加实际的漏洞检测API调用")
    
    return result


if __name__ == "__main__":
    main()

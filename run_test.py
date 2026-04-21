import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from course_registration import (
    CourseRegistrationSystem,
    EnrollmentResult,
    EnrollmentStatus
)
import threading
import time
import random

output_lines = []

def log(msg):
    output_lines.append(msg)
    print(msg)

def save_results():
    with open("test_results.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(output_lines))

def main():
    log("=" * 60)
    log("校园选课系统演示 - 带成功提示")
    log("=" * 60)

    system = CourseRegistrationSystem()

    log("\n【示例1：正常选课 - 显示成功提示】")
    log("-" * 60)
    result = system.enroll(student_id=0, course_id=5)
    result.display()

    log("\n【示例2：重复选课 - 显示错误提示】")
    log("-" * 60)
    result = system.enroll(student_id=0, course_id=10)
    result.display()

    log("\n【示例3：课程名额满后的重试选课 - 显示完整流程】")
    log("-" * 60)
    test_system = CourseRegistrationSystem()
    for i in range(20):
        test_system.enroll(student_id=i, course_id=0)
    for i in range(20, 40):
        test_system.enroll(student_id=i, course_id=1)

    log("   先让课程0（高等数学）和课程1（线性代数）名额满...")
    log(f"   课程0当前人数: {test_system.courses[0].current_count}/20")
    log(f"   课程1当前人数: {test_system.courses[1].current_count}/20")

    log("\n   学生40尝试按顺序选择课程 [0, 1, 2]...")
    result = test_system.enroll_with_retry(
        student_id=40,
        preferred_course_ids=[0, 1, 2],
        max_retries=10
    )
    result.display()

    log("\n【示例4：无效学生ID - 显示错误提示】")
    log("-" * 60)
    result = system.enroll(student_id=9999, course_id=0)
    result.display()

    log("\n【示例5：无效课程ID - 显示错误提示】")
    log("-" * 60)
    result = system.enroll(student_id=1, course_id=9999)
    result.display()

    log("\n【性能测试】")
    log("=" * 60)

    def benchmark_single_enrollment():
        sys = CourseRegistrationSystem()
        student_id = 0
        course_id = 0

        start_time = time.perf_counter()
        sys.enroll(student_id, course_id)
        end_time = time.perf_counter()

        execution_time_ms = (end_time - start_time) * 1000
        return execution_time_ms

    def benchmark_concurrent_enrollment():
        sys = CourseRegistrationSystem()
        threads = []

        start_time = time.perf_counter()

        def enroll_student(student_id):
            preferred_courses = list(range(100))
            result = sys.enroll_with_retry(student_id, preferred_courses)
            return result

        for i in range(2000):
            t = threading.Thread(target=enroll_student, args=(i,))
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        end_time = time.perf_counter()
        total_time_ms = (end_time - start_time) * 1000

        stats = sys.get_enrollment_stats()
        return total_time_ms, stats

    log("\n1. 单次选课性能测试:")
    single_time = benchmark_single_enrollment()
    log(f"   单次执行时间: {single_time:.4f} ms")
    log(f"   性能要求: < 100 ms")
    log(f"   测试结果: {'✓ 通过' if single_time < 100 else '✗ 未通过'}")

    log("\n2. 并发选课性能测试 (2000名学生):")
    total_time, stats = benchmark_concurrent_enrollment()
    log(f"   总执行时间: {total_time:.2f} ms")
    log(f"   平均每学生选课时间: {total_time / 2000:.4f} ms")

    log("\n3. 选课统计信息:")
    log(f"   总学生数: {stats['total_students']}")
    log(f"   总课程数: {stats['total_courses']}")
    log(f"   已选课学生数: {stats['total_enrolled']}")
    log(f"   已用名额: {stats['used_slots']} / {stats['total_slots']}")
    log(f"   剩余名额: {stats['remaining_slots']}")
    log(f"   选课成功率: {stats['enrollment_rate']:.2f}%")

    log("\n" + "=" * 60)
    log("演示完成")
    log("=" * 60)

    log("\n使用说明:")
    log("-" * 60)
    log("1. 单次选课: system.enroll(student_id, course_id)")
    log("   返回 EnrollmentResult 对象，包含成功/失败信息")
    log("   调用 result.display() 显示友好提示")
    log("")
    log("2. 智能重试选课: system.enroll_with_retry(student_id, preferred_course_ids)")
    log("   支持优先选择课程列表，自动重试直到成功")
    log("   返回 EnrollmentResult，包含重试次数和失败课程信息")
    log("")
    log("3. EnrollmentResult 常用属性:")
    log("   - result.success: 布尔值，表示是否成功")
    log("   - result.status: 状态枚举 (SUCCESS, FAILED_*)")
    log("   - result.student_id/student_name: 学生信息")
    log("   - result.course_id/course_name: 课程信息")
    log("   - result.retry_count: 重试次数")
    log("   - result.failed_courses: 曾尝试但已满的课程列表")
    log("   - result.message: 结果消息")
    log("")
    log("4. 提示信息方法:")
    log("   - result.display(): 直接打印友好提示")
    log("   - result.get_success_message(): 获取成功提示字符串")
    log("   - result.get_error_message(): 获取错误提示字符串")
    log("   - result.get_retry_message(): 获取重试信息字符串")

    save_results()
    log(f"\n✓ 测试结果已保存到 test_results.txt")

if __name__ == "__main__":
    main()

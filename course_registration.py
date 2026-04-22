import threading
import time
from typing import Dict, Optional, List, Any
from dataclasses import dataclass, field
from collections import defaultdict
from enum import Enum


class EnrollmentStatus(Enum):
    SUCCESS = "success"
    FAILED_COURSE_FULL = "failed_course_full"
    FAILED_ALREADY_ENROLLED = "failed_already_enrolled"
    FAILED_INVALID_STUDENT = "failed_invalid_student"
    FAILED_INVALID_COURSE = "failed_invalid_course"
    FAILED_ALL_COURSES_FULL = "failed_all_courses_full"


@dataclass
class EnrollmentResult:
    status: EnrollmentStatus
    student_id: int
    student_name: str = ""
    course_id: Optional[int] = None
    course_name: str = ""
    retry_count: int = 0
    failed_courses: List[int] = field(default_factory=list)
    message: str = ""
    success: bool = False

    def get_success_message(self) -> str:
        if not self.success:
            return ""

        return (
            f"\n{'='*60}\n"
            f"🎉 选课成功！\n"
            f"{'='*60}\n"
            f"学生信息：\n"
            f"  • 学生ID: {self.student_id}\n"
            f"  • 学生姓名: {self.student_name}\n"
            f"\n课程信息：\n"
            f"  • 课程ID: {self.course_id}\n"
            f"  • 课程名称: {self.course_name}\n"
        )

    def get_retry_message(self) -> str:
        if self.retry_count == 0:
            return ""

        msg = f"  • 重试次数: {self.retry_count}次\n"
        if self.failed_courses:
            msg += f"  • 曾尝试但已满的课程: {self.failed_courses}\n"
        return msg

    def get_error_message(self) -> str:
        if self.success:
            return ""

        error_msgs = {
            EnrollmentStatus.FAILED_COURSE_FULL: (
                f"❌ 选课失败：课程 {self.course_id} 名额已满！\n"
                f"💡 提示：请选择其他课程或等待有人退课后重试。\n"
            ),
            EnrollmentStatus.FAILED_ALREADY_ENROLLED: (
                f"❌ 选课失败：您已选修了课程 {self.course_id}！\n"
                f"💡 提示：每个学生只能选择一门课程。如需更换，请先退选当前课程。\n"
            ),
            EnrollmentStatus.FAILED_INVALID_STUDENT: (
                f"❌ 选课失败：学生ID {self.student_id} 不存在！\n"
                f"💡 提示：请检查您的学生ID是否正确。\n"
            ),
            EnrollmentStatus.FAILED_INVALID_COURSE: (
                f"❌ 选课失败：课程ID {self.course_id} 不存在！\n"
                f"💡 提示：请从课程列表中选择有效的课程。\n"
            ),
            EnrollmentStatus.FAILED_ALL_COURSES_FULL: (
                f"❌ 选课失败：所有课程名额已满！\n"
                f"💡 提示：本学期选课已结束，请关注下学期选课通知。\n"
            ),
        }

        return error_msgs.get(self.status, f"❌ 选课失败：{self.message}")

    def display(self):
        if self.success:
            print(self.get_success_message())
            if self.retry_count > 0:
                print(self.get_retry_message())
            print("=" * 60)
        else:
            print(f"\n{'='*60}")
            print(self.get_error_message())
            print("=" * 60)


@dataclass
class Course:
    id: int
    name: str
    max_capacity: int = 20
    enrolled_students: List[int] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def current_count(self) -> int:
        return len(self.enrolled_students)

    @property
    def is_full(self) -> bool:
        return self.current_count >= self.max_capacity


@dataclass
class Student:
    id: int
    name: str
    enrolled_course_id: Optional[int] = None


class CourseFullError(Exception):
    """当课程名额已满时抛出的异常"""
    pass


class AlreadyEnrolledError(Exception):
    """当学生已选课时抛出的异常"""
    pass


class CourseRegistrationSystem:
    def __init__(self):
        self.courses: Dict[int, Course] = {}
        self.students: Dict[int, Student] = {}
        self.student_enrollments: Dict[int, int] = {}
        self._global_lock = threading.Lock()
        self._initialize_data()

    def _initialize_data(self):
        course_names = [
            "高等数学", "线性代数", "概率论与数理统计", "大学物理", "大学化学",
            "程序设计基础", "数据结构", "算法设计与分析", "操作系统", "计算机网络",
            "数据库原理", "软件工程", "编译原理", "计算机组成原理", "数字逻辑",
            "离散数学", "数值分析", "人工智能导论", "机器学习", "深度学习",
            "计算机图形学", "计算机视觉", "自然语言处理", "信息安全", "密码学",
            "移动应用开发", "Web开发技术", "云计算基础", "大数据处理", "分布式系统",
            "微服务架构", "容器技术", "DevOps实践", "软件测试", "软件质量管理",
            "项目管理", "产品设计", "用户体验设计", "人机交互", "多媒体技术",
            "虚拟现实技术", "增强现实技术", "游戏开发基础", "嵌入式系统", "物联网技术",
            "传感器网络", "自动控制原理", "信号与系统", "数字信号处理", "通信原理",
            "移动通信", "光纤通信", "网络协议分析", "网络编程", "网络安全技术",
            "防火墙技术", "入侵检测技术", "计算机取证", "数据恢复技术", "量子计算",
            "量子信息科学", "生物信息学", "计算生物学", "计算化学", "计算物理学",
            "金融工程", "量化投资", "保险精算", "统计学", "应用统计学",
            "运筹学", "最优化方法", "数学建模", "数学实验", "复变函数",
            "实变函数", "泛函分析", "拓扑学", "微分几何", "代数几何",
            "微分方程", "偏微分方程", "随机过程", "时间序列分析", "多元统计分析",
            "非参数统计", "贝叶斯统计", "统计学习", "数据挖掘", "商业智能",
            "数据可视化", "文本挖掘", "社交媒体分析", "推荐系统", "知识图谱"
        ]

        for i in range(100):
            course = Course(
                id=i,
                name=course_names[i] if i < len(course_names) else f"课程{i + 1}",
                max_capacity=20
            )
            self.courses[i] = course

        for i in range(2000):
            student = Student(id=i, name=f"学生{i + 1}")
            self.students[i] = student

    def enroll(self, student_id: int, course_id: int) -> EnrollmentResult:
        if student_id not in self.students:
            return EnrollmentResult(
                status=EnrollmentStatus.FAILED_INVALID_STUDENT,
                student_id=student_id,
                course_id=course_id,
                message=f"学生ID {student_id} 不存在",
                success=False
            )

        if course_id not in self.courses:
            student = self.students[student_id]
            return EnrollmentResult(
                status=EnrollmentStatus.FAILED_INVALID_COURSE,
                student_id=student_id,
                student_name=student.name,
                course_id=course_id,
                message=f"课程ID {course_id} 不存在",
                success=False
            )

        student = self.students[student_id]
        course = self.courses[course_id]

        with self._global_lock:
            if student.enrolled_course_id is not None:
                enrolled_course = self.courses[student.enrolled_course_id]
                return EnrollmentResult(
                    status=EnrollmentStatus.FAILED_ALREADY_ENROLLED,
                    student_id=student_id,
                    student_name=student.name,
                    course_id=student.enrolled_course_id,
                    course_name=enrolled_course.name,
                    message=f"学生 {student_id} 已选修课程 {student.enrolled_course_id}",
                    success=False
                )

        with course._lock:
            if course.is_full:
                return EnrollmentResult(
                    status=EnrollmentStatus.FAILED_COURSE_FULL,
                    student_id=student_id,
                    student_name=student.name,
                    course_id=course_id,
                    course_name=course.name,
                    message=f"课程 {course_id} 名额已满",
                    success=False
                )

            course.enrolled_students.append(student_id)

        with self._global_lock:
            student.enrolled_course_id = course_id
            self.student_enrollments[student_id] = course_id

        return EnrollmentResult(
            status=EnrollmentStatus.SUCCESS,
            student_id=student_id,
            student_name=student.name,
            course_id=course_id,
            course_name=course.name,
            message=f"选课成功：{student.name} 成功选修 {course.name}",
            success=True
        )

    def enroll_with_retry(self, student_id: int, preferred_course_ids: List[int],
                          max_retries: int = 100) -> EnrollmentResult:
        if student_id not in self.students:
            return EnrollmentResult(
                status=EnrollmentStatus.FAILED_INVALID_STUDENT,
                student_id=student_id,
                message=f"学生ID {student_id} 不存在",
                success=False
            )

        student = self.students[student_id]

        with self._global_lock:
            if student.enrolled_course_id is not None:
                enrolled_course = self.courses[student.enrolled_course_id]
                return EnrollmentResult(
                    status=EnrollmentStatus.FAILED_ALREADY_ENROLLED,
                    student_id=student_id,
                    student_name=student.name,
                    course_id=student.enrolled_course_id,
                    course_name=enrolled_course.name,
                    message=f"学生 {student_id} 已选修课程 {student.enrolled_course_id}",
                    success=False
                )

        retries = 0
        failed_courses = []
        available_courses = list(self.courses.keys())

        for course_id in preferred_course_ids:
            if retries >= max_retries:
                break

            result = self.enroll(student_id, course_id)
            if result.success:
                result.retry_count = retries
                result.failed_courses = failed_courses.copy()
                return result
            elif result.status == EnrollmentStatus.FAILED_COURSE_FULL:
                retries += 1
                if course_id not in failed_courses:
                    failed_courses.append(course_id)
                continue

        while retries < max_retries:
            for course_id in available_courses:
                if course_id in preferred_course_ids or course_id in failed_courses:
                    continue

                result = self.enroll(student_id, course_id)
                if result.success:
                    result.retry_count = retries
                    result.failed_courses = failed_courses.copy()
                    return result
                elif result.status == EnrollmentStatus.FAILED_COURSE_FULL:
                    retries += 1
                    if course_id not in failed_courses:
                        failed_courses.append(course_id)
                    continue

            if all(course.is_full for course in self.courses.values()):
                break

        return EnrollmentResult(
            status=EnrollmentStatus.FAILED_ALL_COURSES_FULL,
            student_id=student_id,
            student_name=student.name,
            retry_count=retries,
            failed_courses=failed_courses,
            message="所有课程名额已满",
            success=False
        )

    def get_student_enrollment(self, student_id: int) -> Optional[Course]:
        if student_id not in self.students:
            return None

        student = self.students[student_id]
        if student.enrolled_course_id is None:
            return None

        return self.courses.get(student.enrolled_course_id)

    def get_course_enrollment(self, course_id: int) -> List[Student]:
        if course_id not in self.courses:
            return []

        course = self.courses[course_id]
        return [self.students[sid] for sid in course.enrolled_students]

    def get_available_courses(self) -> List[Course]:
        return [course for course in self.courses.values() if not course.is_full]

    def get_enrollment_stats(self) -> Dict:
        total_enrolled = len(self.student_enrollments)
        total_available = sum(1 for course in self.courses.values() if not course.is_full)
        total_slots = sum(course.max_capacity for course in self.courses.values())
        used_slots = sum(course.current_count for course in self.courses.values())

        return {
            "total_students": len(self.students),
            "total_courses": len(self.courses),
            "total_enrolled": total_enrolled,
            "total_available_courses": total_available,
            "total_slots": total_slots,
            "used_slots": used_slots,
            "remaining_slots": total_slots - used_slots,
            "enrollment_rate": total_enrolled / len(self.students) * 100 if self.students else 0
        }


def benchmark_single_enrollment():
    system = CourseRegistrationSystem()
    student_id = 0
    course_id = 0

    start_time = time.perf_counter()
    system.enroll(student_id, course_id)
    end_time = time.perf_counter()

    execution_time_ms = (end_time - start_time) * 1000
    return execution_time_ms


def benchmark_concurrent_enrollment():
    system = CourseRegistrationSystem()
    threads = []

    start_time = time.perf_counter()

    def enroll_student(student_id):
        preferred_courses = list(range(100))
        result = system.enroll_with_retry(student_id, preferred_courses)
        return result

    for i in range(2000):
        t = threading.Thread(target=enroll_student, args=(i,))
        threads.append(t)
        t.start()

    for t in threads:
        t.join()

    end_time = time.perf_counter()
    total_time_ms = (end_time - start_time) * 1000

    stats = system.get_enrollment_stats()
    return total_time_ms, stats


if __name__ == "__main__":
    print("=" * 60)
    print("校园选课系统演示")
    print("=" * 60)

    system = CourseRegistrationSystem()

    print("\n【示例1：正常选课】")
    result = system.enroll(student_id=0, course_id=5)
    result.display()

    print("\n【示例2：重复选课（应该失败）】")
    result = system.enroll(student_id=0, course_id=10)
    result.display()

    print("\n【示例3：课程名额满后的重试选课】")
    test_system = CourseRegistrationSystem()
    for i in range(20):
        test_system.enroll(student_id=i, course_id=0)

    print("   先让课程0（高等数学）名额满...")
    print(f"   课程0当前人数: {test_system.courses[0].current_count}/20")

    result = test_system.enroll_with_retry(
        student_id=20,
        preferred_course_ids=[0, 1, 2],
        max_retries=10
    )
    result.display()

    print("\n【性能测试】")
    print("-" * 60)
    single_time = benchmark_single_enrollment()
    print(f"\n1. 单次选课性能测试:")
    print(f"   单次执行时间: {single_time:.4f} ms")
    print(f"   性能要求: < 100 ms")
    print(f"   测试结果: {'✓ 通过' if single_time < 100 else '✗ 未通过'}")

    print("\n2. 并发选课性能测试 (2000名学生):")
    total_time, stats = benchmark_concurrent_enrollment()
    print(f"   总执行时间: {total_time:.2f} ms")
    print(f"   平均每学生选课时间: {total_time / 2000:.4f} ms")

    print("\n3. 选课统计信息:")
    print(f"   总学生数: {stats['total_students']}")
    print(f"   总课程数: {stats['total_courses']}")
    print(f"   已选课学生数: {stats['total_enrolled']}")
    print(f"   已用名额: {stats['used_slots']} / {stats['total_slots']}")
    print(f"   剩余名额: {stats['remaining_slots']}")
    print(f"   选课成功率: {stats['enrollment_rate']:.2f}%")

    print("\n" + "=" * 60)
    print("演示完成")
    print("=" * 60)

import unittest
import threading
import time
import random
from course_registration import (
    CourseRegistrationSystem,
    Course,
    Student,
    EnrollmentResult,
    EnrollmentStatus,
    benchmark_single_enrollment,
    benchmark_concurrent_enrollment
)


class TestCourseRegistrationSystem(unittest.TestCase):

    def setUp(self):
        self.system = CourseRegistrationSystem()

    def test_system_initialization(self):
        self.assertEqual(len(self.system.courses), 100)
        self.assertEqual(len(self.system.students), 2000)

        for course_id, course in self.system.courses.items():
            self.assertEqual(course.max_capacity, 20)
            self.assertEqual(course.current_count, 0)
            self.assertFalse(course.is_full)

        for student_id, student in self.system.students.items():
            self.assertIsNone(student.enrolled_course_id)

    def test_successful_enrollment(self):
        student_id = 0
        course_id = 0

        result = self.system.enroll(student_id, course_id)

        self.assertTrue(result.success)
        self.assertEqual(result.status, EnrollmentStatus.SUCCESS)
        self.assertEqual(result.student_id, student_id)
        self.assertEqual(result.course_id, course_id)
        self.assertIsNotNone(result.student_name)
        self.assertIsNotNone(result.course_name)

        student = self.system.students[student_id]
        course = self.system.courses[course_id]

        self.assertEqual(student.enrolled_course_id, course_id)
        self.assertEqual(course.current_count, 1)
        self.assertIn(student_id, course.enrolled_students)

    def test_enrollment_result_message(self):
        student_id = 0
        course_id = 5

        result = self.system.enroll(student_id, course_id)

        self.assertTrue(result.success)
        self.assertIn("选课成功", result.message)
        self.assertIn(result.student_name, result.message)
        self.assertIn(result.course_name, result.message)

    def test_enrollment_success_display(self):
        student_id = 0
        course_id = 5

        result = self.system.enroll(student_id, course_id)

        self.assertTrue(result.success)
        success_msg = result.get_success_message()
        self.assertIn("🎉 选课成功！", success_msg)
        self.assertIn("学生ID", success_msg)
        self.assertIn("学生姓名", success_msg)
        self.assertIn("课程ID", success_msg)
        self.assertIn("课程名称", success_msg)
        self.assertEqual(result.get_error_message(), "")

    def test_enroll_nonexistent_student(self):
        result = self.system.enroll(9999, 0)

        self.assertFalse(result.success)
        self.assertEqual(result.status, EnrollmentStatus.FAILED_INVALID_STUDENT)

    def test_enroll_nonexistent_course(self):
        result = self.system.enroll(0, 9999)

        self.assertFalse(result.success)
        self.assertEqual(result.status, EnrollmentStatus.FAILED_INVALID_COURSE)

    def test_already_enrolled_error(self):
        result1 = self.system.enroll(0, 0)
        self.assertTrue(result1.success)

        result2 = self.system.enroll(0, 1)
        self.assertFalse(result2.success)
        self.assertEqual(result2.status, EnrollmentStatus.FAILED_ALREADY_ENROLLED)
        self.assertEqual(result2.course_id, 0)

    def test_already_enrolled_error_message(self):
        self.system.enroll(0, 0)
        result = self.system.enroll(0, 1)

        self.assertFalse(result.success)
        error_msg = result.get_error_message()
        self.assertIn("您已选修了课程", error_msg)
        self.assertIn("每个学生只能选择一门课程", error_msg)
        self.assertEqual(result.get_success_message(), "")

    def test_course_full_error(self):
        course_id = 0

        for i in range(20):
            result = self.system.enroll(i, course_id)
            self.assertTrue(result.success)

        course = self.system.courses[course_id]
        self.assertTrue(course.is_full)
        self.assertEqual(course.current_count, 20)

        result = self.system.enroll(20, course_id)
        self.assertFalse(result.success)
        self.assertEqual(result.status, EnrollmentStatus.FAILED_COURSE_FULL)

    def test_course_full_error_message(self):
        for i in range(20):
            self.system.enroll(i, 0)

        result = self.system.enroll(20, 0)
        self.assertFalse(result.success)

        error_msg = result.get_error_message()
        self.assertIn("名额已满", error_msg)
        self.assertIn("请选择其他课程", error_msg)

    def test_enroll_with_retry_preferred_courses(self):
        student_id = 0
        preferred_courses = [5, 10, 15]

        result = self.system.enroll_with_retry(student_id, preferred_courses)

        self.assertTrue(result.success)
        self.assertEqual(result.course_id, 5)
        self.assertEqual(result.retry_count, 0)
        self.assertEqual(len(result.failed_courses), 0)

        student = self.system.students[student_id]
        self.assertEqual(student.enrolled_course_id, 5)

    def test_enroll_with_retry_course_full(self):
        course_id = 0

        for i in range(20):
            self.system.enroll(i, course_id)

        student_id = 20
        preferred_courses = [0, 1]

        result = self.system.enroll_with_retry(student_id, preferred_courses)

        self.assertTrue(result.success)
        self.assertEqual(result.course_id, 1)
        self.assertEqual(result.retry_count, 1)
        self.assertIn(0, result.failed_courses)

        student = self.system.students[student_id]
        self.assertEqual(student.enrolled_course_id, 1)

    def test_enroll_with_retry_display_message(self):
        for i in range(20):
            self.system.enroll(i, 0)
        for i in range(20, 40):
            self.system.enroll(i, 1)

        result = self.system.enroll_with_retry(40, [0, 1, 2])

        self.assertTrue(result.success)
        self.assertEqual(result.course_id, 2)
        self.assertEqual(result.retry_count, 2)
        self.assertIn(0, result.failed_courses)
        self.assertIn(1, result.failed_courses)

        success_msg = result.get_success_message()
        self.assertIn("🎉 选课成功！", success_msg)

        retry_msg = result.get_retry_message()
        self.assertIn("重试次数", retry_msg)
        self.assertIn("曾尝试但已满的课程", retry_msg)

    def test_get_student_enrollment(self):
        self.system.enroll(0, 5)

        course = self.system.get_student_enrollment(0)
        self.assertIsNotNone(course)
        self.assertEqual(course.id, 5)

        no_enrollment = self.system.get_student_enrollment(1)
        self.assertIsNone(no_enrollment)

        invalid_student = self.system.get_student_enrollment(9999)
        self.assertIsNone(invalid_student)

    def test_get_course_enrollment(self):
        self.system.enroll(0, 0)
        self.system.enroll(1, 0)

        students = self.system.get_course_enrollment(0)
        self.assertEqual(len(students), 2)
        student_ids = [s.id for s in students]
        self.assertIn(0, student_ids)
        self.assertIn(1, student_ids)

        empty_course = self.system.get_course_enrollment(1)
        self.assertEqual(len(empty_course), 0)

        invalid_course = self.system.get_course_enrollment(9999)
        self.assertEqual(len(invalid_course), 0)

    def test_get_available_courses(self):
        available = self.system.get_available_courses()
        self.assertEqual(len(available), 100)

        for i in range(20):
            self.system.enroll(i, 0)

        available = self.system.get_available_courses()
        self.assertEqual(len(available), 99)

        for course in available:
            self.assertNotEqual(course.id, 0)

    def test_get_enrollment_stats(self):
        stats = self.system.get_enrollment_stats()
        self.assertEqual(stats["total_students"], 2000)
        self.assertEqual(stats["total_courses"], 100)
        self.assertEqual(stats["total_enrolled"], 0)
        self.assertEqual(stats["total_available_courses"], 100)
        self.assertEqual(stats["total_slots"], 2000)
        self.assertEqual(stats["used_slots"], 0)
        self.assertEqual(stats["remaining_slots"], 2000)
        self.assertEqual(stats["enrollment_rate"], 0)

        self.system.enroll(0, 0)
        self.system.enroll(1, 0)

        stats = self.system.get_enrollment_stats()
        self.assertEqual(stats["total_enrolled"], 2)
        self.assertEqual(stats["used_slots"], 2)
        self.assertEqual(stats["remaining_slots"], 1998)
        self.assertEqual(stats["enrollment_rate"], 0.1)


class TestConcurrentEnrollment(unittest.TestCase):

    def test_concurrent_enrollment(self):
        system = CourseRegistrationSystem()
        threads = []
        results = []
        lock = threading.Lock()

        def enroll_student(student_id):
            preferred_courses = list(range(100))
            random.shuffle(preferred_courses)
            result = system.enroll_with_retry(student_id, preferred_courses)
            with lock:
                results.append(result)

        for i in range(2000):
            t = threading.Thread(target=enroll_student, args=(i,))
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        stats = system.get_enrollment_stats()

        self.assertEqual(stats["total_enrolled"], 2000)
        self.assertEqual(stats["used_slots"], 2000)
        self.assertEqual(stats["remaining_slots"], 0)
        self.assertEqual(stats["enrollment_rate"], 100)

        for result in results:
            self.assertTrue(result.success)

        for course in system.courses.values():
            self.assertEqual(course.current_count, 20)
            self.assertTrue(course.is_full)

        enrolled_course_ids = set()
        for student in system.students.values():
            self.assertIsNotNone(student.enrolled_course_id)
            enrolled_course_ids.add(student.enrolled_course_id)

        self.assertEqual(len(enrolled_course_ids), 100)

    def test_course_capacity_consistency(self):
        system = CourseRegistrationSystem()
        threads = []

        def enroll_race_condition():
            for _ in range(10):
                student_id = random.randint(0, 1999)
                course_id = random.randint(0, 99)
                result = system.enroll(student_id, course_id)

        for _ in range(100):
            t = threading.Thread(target=enroll_race_condition)
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        for course in system.courses.values():
            self.assertLessEqual(course.current_count, 20)

        enrolled_students = set()
        for course in system.courses.values():
            for student_id in course.enrolled_students:
                self.assertNotIn(student_id, enrolled_students)
                enrolled_students.add(student_id)


class TestPerformance(unittest.TestCase):

    def test_single_enrollment_performance(self):
        execution_time_ms = benchmark_single_enrollment()

        print(f"\n单次选课执行时间: {execution_time_ms:.4f} ms")
        print(f"性能要求: < 100 ms")
        print(f"测试结果: {'✓ 通过' if execution_time_ms < 100 else '✗ 未通过'}")

        self.assertLess(execution_time_ms, 100)

    def test_concurrent_enrollment_performance(self):
        total_time_ms, stats = benchmark_concurrent_enrollment()

        avg_time_per_student = total_time_ms / 2000

        print(f"\n并发选课总执行时间 (2000名学生): {total_time_ms:.2f} ms")
        print(f"平均每学生选课时间: {avg_time_per_student:.4f} ms")
        print(f"选课成功率: {stats['enrollment_rate']:.2f}%")

        self.assertLess(avg_time_per_student, 100)
        self.assertEqual(stats["enrollment_rate"], 100)


if __name__ == "__main__":
    unittest.main(verbosity=2)

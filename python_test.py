import sys
print(f"Python版本: {sys.version}")
print(f"Python路径: {sys.executable}")

with open("python_test.txt", "w") as f:
    f.write("Python测试成功\n")
    f.write(f"Python版本: {sys.version}\n")

print("测试完成，文件已写入")

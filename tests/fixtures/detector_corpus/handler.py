import os
import subprocess


def run(user_input, cursor):
    eval(user_input)
    os.system("ls " + user_input)
    subprocess.run(user_input, shell=True)
    cursor.execute(f"SELECT * FROM users WHERE name = '{user_input}'")

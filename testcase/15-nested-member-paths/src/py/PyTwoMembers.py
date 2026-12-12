import os


class PyTwoMembersInner:
    def __init__(self):
        self.value = ''


class PyTwoMembersHolder:
    def __init__(self):
        self.first = PyTwoMembersInner()
        self.second = PyTwoMembersInner()


def py_two_members():
    holder = PyTwoMembersHolder()
    holder.first.value = os.environ.get('HEADLINE', '')
    print(holder.second.value)

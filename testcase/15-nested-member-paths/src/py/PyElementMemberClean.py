import os


class PyPlainSlotBox:
    def __init__(self):
        self.value = ''


def py_element_member_clean():
    boxes = []
    boxes.append(PyPlainSlotBox())
    boxes[0].value = 'a constant headline'
    print(boxes[0].value)

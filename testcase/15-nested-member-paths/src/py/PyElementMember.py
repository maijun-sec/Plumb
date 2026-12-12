import os


class PySlotBox:
    def __init__(self):
        self.value = ''


def py_element_member():
    boxes = []
    boxes.append(PySlotBox())
    boxes[0].value = os.environ.get('HEADLINE', '')
    print(boxes[0].value)

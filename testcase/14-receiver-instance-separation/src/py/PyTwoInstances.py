import os


class MemoBox:
    def __init__(self):
        self.headline = ''

    def save_headline(self, value):
        self.headline = value

    def print_headline(self):
        print(self.headline)


def publish_other():
    first = MemoBox()
    second = MemoBox()
    first.save_headline(os.environ.get('HEADLINE', ''))
    second.print_headline()

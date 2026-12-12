import os


class SingleMemo:
    def __init__(self):
        self.title = ''

    def keep_title(self, value):
        self.title = value

    def show_title(self):
        print(self.title)


def publish_same():
    only = SingleMemo()
    only.keep_title(os.environ.get('HEADLINE', ''))
    only.show_title()

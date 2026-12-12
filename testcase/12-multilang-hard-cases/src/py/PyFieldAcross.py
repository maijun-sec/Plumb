import os


class Report:
    def __init__(self):
        self.payload = ''

    def set_payload(self):
        self.payload = os.environ.get('NAME')

    def display_report(self):
        print(self.payload)


def handle():
    r = Report()
    r.set_payload()
    r.display_report()

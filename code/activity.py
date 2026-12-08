import csv
import os


class Activity:
    def __init__(self, root):
        self.rows = list(csv.DictReader(open(os.path.join(root, "system_activity.csv"))))
        self.catalog_links = [r for r in self.rows if r["event_type"] == "LINK_RESOURCE_IDENTITY"]

"""Dữ liệu mẫu: python seed.py"""
from database import SessionLocal
from models import Child, Parent, PolicyRule
from security import hash_password, vn_today_str
from main import ALWAYS_ALLOW, FILTER_GROUPS

BLOCK = ("Mạng xã hội", "Trò chơi trực tuyến", "Cờ bạc & Cá cược", "Không phù hợp lứa tuổi", "DoH & Vượt rào")

def seed():
    with SessionLocal() as db:
        if db.query(Child).filter(Child.username == "child_demo").first():
            return print("Đã có dữ liệu mẫu.")
        p = db.query(Parent).filter(Parent.username == "parent_demo").first()
        if not p:
            p = Parent(username="parent_demo", full_name="Phụ huynh Demo", password_hash=hash_password("DemoParent@2026!"))
            db.add(p)
            db.flush()
        c = Child(username="child_demo", name="Bé An (Demo)", parent_id=p.id, last_reset_date=vn_today_str(),
                  password_hash=hash_password("DemoChild@2026!"))
        db.add(c)
        db.flush()
        for group in BLOCK:
            for domain in set(FILTER_GROUPS[group]) - set(ALWAYS_ALLOW):
                if not db.query(PolicyRule).filter_by(child_id=c.id, target=domain).first():
                    db.add(PolicyRule(child_id=c.id, category="domain", target=domain, group_name=group, allowed=False))
                    db.flush()
        db.commit()
        print("Đã tạo parent_demo và child_demo.")

if __name__ == "__main__":
    seed()

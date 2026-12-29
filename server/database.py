import os
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker, declarative_base

DB_PATH = os.environ.get("OGK_DB_PATH", os.path.join(os.path.dirname(__file__), "ogk_server.db"))
DATABASE_URL = f"sqlite:///{DB_PATH}"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
    future=True,
)

@event.listens_for(engine, "connect")
def _set_sqlite_pragma(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL;")
    cursor.execute("PRAGMA foreign_keys=ON;")
    cursor.close()

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)
Base = declarative_base()

def migrate():
    """Chạy các tệp migrations/NNN_*.sql chưa áp dụng (đánh dấu bằng PRAGMA user_version)."""
    folder = os.path.join(os.path.dirname(__file__), "migrations")
    with engine.begin() as con:
        done = con.exec_driver_sql("PRAGMA user_version").scalar()
        for name in sorted(os.listdir(folder)):
            number = int(name.split("_")[0])
            if number <= done:
                continue
            with open(os.path.join(folder, name), encoding="utf-8") as fh:
                for stmt in filter(str.strip, fh.read().split(";")):
                    try:
                        con.exec_driver_sql(stmt)
                    except Exception as e:  # CSDL mới đã có sẵn cột
                        if "duplicate column" not in str(e):
                            raise
            con.exec_driver_sql(f"PRAGMA user_version = {number}")

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

import json
import os
import sqlite3
from datetime import datetime

# Store the SQLite database file inside the ScamShield folder
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "scamshield.db")


def get_connection():
    """Create and return a connection to the SQLite database."""
    conn = sqlite3.connect(DB_PATH)
    # Return rows as dictionary-like objects for easy access in Python and Jinja2
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create the analyses table automatically if it does not already exist."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS analyses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            analysis_type TEXT NOT NULL,
            content TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            indicators TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()


def save_analysis(analysis_type, content, risk_score, risk_level, indicators):
    """Save a completed message or URL analysis into SQLite and return its ID."""
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    indicators_json = json.dumps(indicators)

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO analyses (analysis_type, content, risk_score, risk_level, indicators, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (analysis_type, content, risk_score, risk_level, indicators_json, created_at),
    )
    conn.commit()
    new_id = cursor.lastrowid
    conn.close()
    return new_id


def _row_to_dict(row):
    """Convert a SQLite Row into a plain dictionary with parsed indicators."""
    if row is None:
        return None
    item = dict(row)
    try:
        item["indicators"] = json.loads(item["indicators"])
    except (ValueError, TypeError):
        item["indicators"] = []
    return item


def get_all_analyses():
    """Return all saved analyses ordered from newest to oldest."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT id, analysis_type, content, risk_score, risk_level, indicators, created_at
        FROM analyses
        ORDER BY id DESC
        """
    )
    rows = cursor.fetchall()
    conn.close()
    return [_row_to_dict(row) for row in rows]


def get_recent_analyses(limit=5):
    """Return the most recent analyses for the home dashboard."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT id, analysis_type, content, risk_score, risk_level, indicators, created_at
        FROM analyses
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
    )
    rows = cursor.fetchall()
    conn.close()
    return [_row_to_dict(row) for row in rows]


def get_analysis_by_id(analysis_id):
    """Fetch a single analysis record by its ID."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT id, analysis_type, content, risk_score, risk_level, indicators, created_at
        FROM analyses
        WHERE id = ?
        """,
        (analysis_id,),
    )
    row = cursor.fetchone()
    conn.close()
    return _row_to_dict(row)


def get_analysis_stats():
    """Return total analysis count and breakdown by risk level."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) AS total FROM analyses")
    total = cursor.fetchone()["total"]

    cursor.execute(
        """
        SELECT risk_level, COUNT(*) AS count
        FROM analyses
        GROUP BY risk_level
        """
    )
    counts = {"Low Risk": 0, "Medium Risk": 0, "High Risk": 0}
    for row in cursor.fetchall():
        if row["risk_level"] in counts:
            counts[row["risk_level"]] = row["count"]

    conn.close()
    return {
        "total": total,
        "low": counts["Low Risk"],
        "medium": counts["Medium Risk"],
        "high": counts["High Risk"],
    }


def delete_analysis(analysis_id):
    """Delete a single analysis record by its ID. Returns True if deleted."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM analyses WHERE id = ?", (analysis_id,))
    deleted = cursor.rowcount > 0
    conn.commit()
    conn.close()
    return deleted


def clear_all_analyses():
    """Delete all saved analyses from the database."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM analyses")
    conn.commit()
    conn.close()

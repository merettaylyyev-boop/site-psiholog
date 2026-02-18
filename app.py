# ============================================================
# Guga AI - Backend (Flask)
# Анализ личности по тексту через OpenRouter API
# ============================================================

import os
import json
import sqlite3
import hashlib
import time
from datetime import datetime
from functools import wraps
from flask import (
    Flask, render_template, request, jsonify,
    session, redirect, url_for, make_response, send_file
)
import requests

# ── PDF генерация ──────────────────────────────────────────
try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.lib import colors
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer,
        HRFlowable, Table, TableStyle
    )
    from reportlab.lib.enums import TA_LEFT, TA_CENTER
    from io import BytesIO
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False

# ── Конфигурация ───────────────────────────────────────────
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "Gguga-AI")

# OpenRouter API ключ (установить в переменных среды или .env)
OPENROUTER_API_KEY = os.environ.get("OPENROUTER_API_KEY", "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")
OPENROUTER_API_URL = "https://openrouter.ai/api/v1/chat/completions"
OPENROUTER_MODEL   = "openai/gpt-4o-mini"  # можно сменить на любую модель

# Захардкоженные учётные данные администратора
ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "password"  # В продакшене менять на хеш

# Лимиты
MAX_TEXT_LENGTH   = 5000   # символов
MIN_TEXT_LENGTH   = 50     # символов
RATE_LIMIT_WINDOW = 60     # секунд
RATE_LIMIT_MAX    = 5      # запросов в окне

# ── База данных ────────────────────────────────────────────
DATABASE = "database.sqlite"

def get_db():
    """Получить соединение с базой данных."""
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Инициализация таблиц базы данных."""
    conn = get_db()
    cur  = conn.cursor()

    # Таблица анализов
    cur.execute("""
        CREATE TABLE IF NOT EXISTS analyses (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address  TEXT    NOT NULL,
            input_text  TEXT    NOT NULL,
            result_json TEXT    NOT NULL,
            created_at  TEXT    NOT NULL,
            user_agent  TEXT
        )
    """)

    # Таблица настроек (maintenance mode и др.)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS settings (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
    """)

    # Таблица для rate-limiting
    cur.execute("""
        CREATE TABLE IF NOT EXISTS rate_limit (
            ip_address TEXT    NOT NULL,
            timestamp  INTEGER NOT NULL
        )
    """)

    # Значения настроек по умолчанию
    cur.execute("""
        INSERT OR IGNORE INTO settings (key, value)
        VALUES ('maintenance_mode', '0')
    """)

    conn.commit()
    conn.close()

# ── Rate Limiting ──────────────────────────────────────────
def check_rate_limit(ip: str) -> bool:
    """
    Проверить лимит запросов для IP.
    Возвращает True если запрос разрешён, False если превышен лимит.
    """
    conn = get_db()
    cur  = conn.cursor()
    now  = int(time.time())
    window_start = now - RATE_LIMIT_WINDOW

    # Удалить устаревшие записи
    cur.execute(
        "DELETE FROM rate_limit WHERE timestamp < ?",
        (window_start,)
    )

    # Подсчитать запросы в текущем окне
    cur.execute(
        "SELECT COUNT(*) FROM rate_limit WHERE ip_address = ? AND timestamp >= ?",
        (ip, window_start)
    )
    count = cur.fetchone()[0]

    if count >= RATE_LIMIT_MAX:
        conn.commit()
        conn.close()
        return False

    # Добавить текущий запрос
    cur.execute(
        "INSERT INTO rate_limit (ip_address, timestamp) VALUES (?, ?)",
        (ip, now)
    )
    conn.commit()
    conn.close()
    return True

# ── Maintenance Mode ───────────────────────────────────────
def is_maintenance():
    """Проверить режим технического обслуживания."""
    conn = get_db()
    cur  = conn.cursor()
    cur.execute("SELECT value FROM settings WHERE key = 'maintenance_mode'")
    row = cur.fetchone()
    conn.close()
    return row and row["value"] == "1"

# ── Декоратор для защиты админки ──────────────────────────
def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("admin_logged_in"):
            return redirect(url_for("admin_login"))
        return f(*args, **kwargs)
    return decorated

# ── OpenRouter API ─────────────────────────────────────────
def build_analysis_prompt(text: str) -> str:
    """Построить prompt для анализа личности."""
    return f"""Ты — экспертный психолог и аналитик личности. Проанализируй следующий текст и предоставь глубокий анализ личности автора.

Текст для анализа:
\"\"\"
{text}
\"\"\"

Предоставь анализ строго в формате JSON со следующей структурой (без markdown-оберток, только чистый JSON):
{{
    "cognitive_style": {{
        "title": "Когнитивный стиль",
        "description": "Подробное описание когнитивного стиля (3-5 предложений)",
        "keywords": ["ключевое слово 1", "ключевое слово 2", "ключевое слово 3"]
    }},
    "personality_traits": {{
        "title": "Личностные черты",
        "description": "Подробное описание личностных черт (3-5 предложений)",
        "traits": [
            {{"name": "Черта 1", "level": 85}},
            {{"name": "Черта 2", "level": 70}},
            {{"name": "Черта 3", "level": 60}},
            {{"name": "Черта 4", "level": 75}},
            {{"name": "Черта 5", "level": 50}}
        ]
    }},
    "strengths": {{
        "title": "Сильные стороны",
        "items": [
            {{"title": "Сила 1", "description": "Описание"}},
            {{"title": "Сила 2", "description": "Описание"}},
            {{"title": "Сила 3", "description": "Описание"}}
        ]
    }},
    "weaknesses": {{
        "title": "Слабые стороны",
        "items": [
            {{"title": "Слабость 1", "description": "Описание"}},
            {{"title": "Слабость 2", "description": "Описание"}},
            {{"title": "Слабость 3", "description": "Описание"}}
        ]
    }},
    "hidden_motivations": {{
        "title": "Скрытые мотивации",
        "description": "Подробное описание скрытых мотиваций (3-5 предложений)",
        "motivations": ["Мотивация 1", "Мотивация 2", "Мотивация 3"]
    }},
    "recommendations": {{
        "title": "Рекомендации",
        "items": [
            {{"title": "Рекомендация 1", "description": "Подробное описание"}},
            {{"title": "Рекомендация 2", "description": "Подробное описание"}},
            {{"title": "Рекомендация 3", "description": "Подробное описание"}}
        ]
    }},
    "summary": "Краткое общее резюме анализа личности (2-3 предложения)"
}}

Отвечай только JSON, без дополнительного текста."""

def call_openrouter_api(text: str) -> dict:
    """
    Вызов OpenRouter API для анализа текста.
    Возвращает словарь с результатами анализа.
    """
    if not OPENROUTER_API_KEY or OPENROUTER_API_KEY == "your-openrouter-api-key-here":
        raise ValueError("OpenRouter API ключ не настроен. Установите OPENROUTER_API_KEY.")

    headers = {
        "Authorization": f"Bearer {OPENROUTER_API_KEY}",
        "Content-Type":  "application/json",
        "HTTP-Referer":  "https://guga-ai.com",
        "X-Title":       "Guga AI"
    }

    payload = {
        "model":    OPENROUTER_MODEL,
        "messages": [
            {
                "role":    "user",
                "content": build_analysis_prompt(text)
            }
        ],
        "temperature": 0.7,
        "max_tokens":  2000
    }

    try:
        response = requests.post(
            OPENROUTER_API_URL,
            headers=headers,
            json=payload,
            timeout=60
        )
        response.raise_for_status()
    except requests.exceptions.Timeout:
        raise ConnectionError("Превышено время ожидания ответа от API. Попробуйте позже.")
    except requests.exceptions.ConnectionError:
        raise ConnectionError("Ошибка подключения к API. Проверьте интернет-соединение.")
    except requests.exceptions.HTTPError as e:
        if response.status_code == 401:
            raise ValueError("Неверный API ключ OpenRouter.")
        elif response.status_code == 429:
            raise ValueError("Превышен лимит запросов к API. Попробуйте позже.")
        else:
            raise ValueError(f"Ошибка API: {response.status_code}")

    # Парсинг ответа
    try:
        data    = response.json()
        content = data["choices"][0]["message"]["content"].strip()

        # Очистить от возможных markdown-оберток
        if content.startswith("```"):
            content = content.split("```")[1]
            if content.startswith("json"):
                content = content[4:]
        if content.endswith("```"):
            content = content[:-3]
        content = content.strip()

        result = json.loads(content)
        return result
    except (KeyError, IndexError):
        raise ValueError("Некорректный формат ответа от API.")
    except json.JSONDecodeError:
        raise ValueError("Не удалось разобрать JSON ответ от API.")

# ── Генерация PDF ──────────────────────────────────────────
def generate_pdf(result: dict, input_text: str) -> BytesIO:
    """Генерация PDF-отчёта с результатами анализа."""
    buffer = BytesIO()
    doc    = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=2*cm,
        leftMargin=2*cm,
        topMargin=2*cm,
        bottomMargin=2*cm
    )

    styles   = getSampleStyleSheet()
    elements = []

    # Стили
    title_style = ParagraphStyle(
        "CustomTitle",
        parent=styles["Title"],
        fontSize=24,
        textColor=colors.HexColor("#1a1a2e"),
        spaceAfter=8,
        fontName="Helvetica-Bold"
    )
    subtitle_style = ParagraphStyle(
        "CustomSubtitle",
        parent=styles["Normal"],
        fontSize=11,
        textColor=colors.HexColor("#6b7280"),
        spaceAfter=20
    )
    section_style = ParagraphStyle(
        "SectionTitle",
        parent=styles["Heading2"],
        fontSize=14,
        textColor=colors.HexColor("#1a1a2e"),
        spaceBefore=16,
        spaceAfter=8,
        fontName="Helvetica-Bold"
    )
    body_style = ParagraphStyle(
        "BodyText",
        parent=styles["Normal"],
        fontSize=10,
        textColor=colors.HexColor("#374151"),
        spaceAfter=6,
        leading=16
    )
    item_title_style = ParagraphStyle(
        "ItemTitle",
        parent=styles["Normal"],
        fontSize=11,
        textColor=colors.HexColor("#1a1a2e"),
        fontName="Helvetica-Bold",
        spaceAfter=3
    )

    # Заголовок
    elements.append(Paragraph("Guga AI", title_style))
    elements.append(Paragraph(
        f"Анализ личности по тексту  |  {datetime.now().strftime('%d.%m.%Y %H:%M')}",
        subtitle_style
    ))
    elements.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#e5e7eb")))
    elements.append(Spacer(1, 12))

    # Резюме
    if "summary" in result:
        elements.append(Paragraph("Общее резюме", section_style))
        elements.append(Paragraph(result["summary"], body_style))
        elements.append(Spacer(1, 8))

    # Разделы
    sections_order = [
        "cognitive_style",
        "personality_traits",
        "strengths",
        "weaknesses",
        "hidden_motivations",
        "recommendations"
    ]

    for section_key in sections_order:
        if section_key not in result:
            continue
        section = result[section_key]

        elements.append(HRFlowable(
            width="100%", thickness=0.5,
            color=colors.HexColor("#f3f4f6")
        ))
        elements.append(Paragraph(section.get("title", section_key), section_style))

        # Описание
        if "description" in section:
            elements.append(Paragraph(section["description"], body_style))

        # Ключевые слова
        if "keywords" in section:
            kw = " | ".join(section["keywords"])
            elements.append(Paragraph(f"<i>{kw}</i>", body_style))

        # Черты личности
        if "traits" in section:
            for trait in section["traits"]:
                elements.append(Paragraph(
                    f"• {trait['name']}: {trait['level']}%",
                    body_style
                ))

        # Элементы списка (сильные/слабые стороны, рекомендации)
        if "items" in section:
            for item in section["items"]:
                elements.append(Paragraph(f"• {item['title']}", item_title_style))
                if "description" in item:
                    elements.append(Paragraph(f"  {item['description']}", body_style))

        # Мотивации
        if "motivations" in section:
            for m in section["motivations"]:
                elements.append(Paragraph(f"• {m}", body_style))

        elements.append(Spacer(1, 8))

    # Исходный текст
    elements.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#e5e7eb")))
    elements.append(Paragraph("Исходный текст (фрагмент)", section_style))
    preview = input_text[:500] + ("..." if len(input_text) > 500 else "")
    elements.append(Paragraph(preview, body_style))

    # Футер
    elements.append(Spacer(1, 20))
    footer_style = ParagraphStyle(
        "Footer",
        parent=styles["Normal"],
        fontSize=8,
        textColor=colors.HexColor("#9ca3af"),
        alignment=TA_CENTER
    )
    elements.append(Paragraph(
        "Создано Guga AI | guga-ai.com | Анализ носит ознакомительный характер",
        footer_style
    ))

    doc.build(elements)
    buffer.seek(0)
    return buffer

# ══════════════════════════════════════════════════════════
# МАРШРУТЫ
# ══════════════════════════════════════════════════════════

# ── Главная страница ───────────────────────────────────────
@app.route("/")
def index():
    if is_maintenance() and not session.get("admin_logged_in"):
        return render_template("maintenance.html"), 503
    return render_template("index.html")

# ── О сервисе ──────────────────────────────────────────────
@app.route("/about")
def about():
    return render_template("about.html")

# ── API: Анализ текста ─────────────────────────────────────
@app.route("/api/analyze", methods=["POST"])
def analyze():
    """Эндпоинт для анализа текста."""
    ip = request.remote_addr or "unknown"

    # Проверка maintenance mode
    if is_maintenance() and not session.get("admin_logged_in"):
        return jsonify({
            "error": "Сервис временно недоступен. Ведутся технические работы."
        }), 503

    # Rate limiting
    if not check_rate_limit(ip):
        return jsonify({
            "error": f"Превышен лимит запросов. Максимум {RATE_LIMIT_MAX} запросов в минуту."
        }), 429

    # Получить и валидировать текст
    data = request.get_json(silent=True)
    if not data or "text" not in data:
        return jsonify({"error": "Текст не передан."}), 400

    text = data["text"].strip()

    if not text:
        return jsonify({"error": "Введите текст для анализа."}), 400

    if len(text) < MIN_TEXT_LENGTH:
        return jsonify({
            "error": f"Текст слишком короткий. Минимум {MIN_TEXT_LENGTH} символов."
        }), 400

    if len(text) > MAX_TEXT_LENGTH:
        return jsonify({
            "error": f"Текст слишком длинный. Максимум {MAX_TEXT_LENGTH} символов."
        }), 400

    # Вызов API
    try:
        result = call_openrouter_api(text)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except ConnectionError as e:
        return jsonify({"error": str(e)}), 503
    except Exception as e:
        app.logger.error(f"Unexpected error: {e}")
        return jsonify({"error": "Внутренняя ошибка сервера. Попробуйте позже."}), 500

    # Сохранить в базу данных
    try:
        conn = get_db()
        cur  = conn.cursor()
        cur.execute("""
            INSERT INTO analyses (ip_address, input_text, result_json, created_at, user_agent)
            VALUES (?, ?, ?, ?, ?)
        """, (
            ip,
            text[:1000],  # сохраняем первые 1000 символов
            json.dumps(result, ensure_ascii=False),
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            request.headers.get("User-Agent", "")[:255]
        ))
        analysis_id = cur.lastrowid
        conn.commit()
        conn.close()
    except Exception as e:
        app.logger.error(f"DB error: {e}")
        analysis_id = None

    return jsonify({
        "success":     True,
        "result":      result,
        "analysis_id": analysis_id
    })

# ── API: Скачать PDF ───────────────────────────────────────
@app.route("/api/download-pdf/<int:analysis_id>", methods=["GET"])
def download_pdf(analysis_id):
    """Скачать PDF-отчёт по ID анализа."""
    if not REPORTLAB_AVAILABLE:
        return jsonify({"error": "PDF генерация недоступна. Установите reportlab."}), 500

    conn = get_db()
    cur  = conn.cursor()
    cur.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,))
    row = cur.fetchone()
    conn.close()

    if not row:
        return jsonify({"error": "Анализ не найден."}), 404

    try:
        result     = json.loads(row["result_json"])
        pdf_buffer = generate_pdf(result, row["input_text"])

        response = make_response(pdf_buffer.read())
        response.headers["Content-Type"]        = "application/pdf"
        response.headers["Content-Disposition"] = (
            f"attachment; filename=guga-ai-analysis-{analysis_id}.pdf"
        )
        return response
    except Exception as e:
        app.logger.error(f"PDF generation error: {e}")
        return jsonify({"error": "Ошибка генерации PDF."}), 500

# ── API: PDF из JSON (без сохранения) ─────────────────────
@app.route("/api/generate-pdf", methods=["POST"])
def generate_pdf_direct():
    """Генерация PDF напрямую из переданного JSON результата."""
    if not REPORTLAB_AVAILABLE:
        return jsonify({"error": "PDF генерация недоступна."}), 500

    data = request.get_json(silent=True)
    if not data or "result" not in data:
        return jsonify({"error": "Данные не переданы."}), 400

    try:
        pdf_buffer = generate_pdf(
            data["result"],
            data.get("input_text", "Текст не сохранён")
        )
        response = make_response(pdf_buffer.read())
        response.headers["Content-Type"]        = "application/pdf"
        response.headers["Content-Disposition"] = "attachment; filename=guga-ai-analysis.pdf"
        return response
    except Exception as e:
        app.logger.error(f"PDF error: {e}")
        return jsonify({"error": "Ошибка генерации PDF."}), 500

# ══════════════════════════════════════════════════════════
# АДМИНИСТРАТИВНАЯ ПАНЕЛЬ
# ══════════════════════════════════════════════════════════

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    """Страница входа в админ-панель."""
    error = None

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
            session["admin_logged_in"] = True
            return redirect(url_for("admin_panel"))
        else:
            error = "Неверный логин или пароль."

    return render_template("admin_login.html", error=error)

@app.route("/admin/logout")
def admin_logout():
    """Выход из админ-панели."""
    session.pop("admin_logged_in", None)
    return redirect(url_for("admin_login"))

@app.route("/admin")
@admin_required
def admin_panel():
    """Главная страница административной панели."""
    conn = get_db()
    cur  = conn.cursor()

    # Все анализы
    cur.execute("""
        SELECT id, ip_address, created_at, user_agent,
               SUBSTR(input_text, 1, 100) as preview
        FROM analyses
        ORDER BY created_at DESC
    """)
    analyses = cur.fetchall()

    # Статистика
    cur.execute("SELECT COUNT(*) FROM analyses")
    total_count = cur.fetchone()[0]

    cur.execute("""
        SELECT COUNT(*) FROM analyses
        WHERE created_at >= datetime('now', '-1 day')
    """)
    today_count = cur.fetchone()[0]

    cur.execute("""
        SELECT COUNT(DISTINCT ip_address) FROM analyses
    """)
    unique_ips = cur.fetchone()[0]

    cur.execute("""
        SELECT ip_address, COUNT(*) as cnt
        FROM analyses
        GROUP BY ip_address
        ORDER BY cnt DESC
        LIMIT 5
    """)
    top_ips = cur.fetchall()

    # Настройки
    cur.execute("SELECT value FROM settings WHERE key = 'maintenance_mode'")
    row  = cur.fetchone()
    maintenance = row["value"] == "1" if row else False

    conn.close()

    return render_template("admin.html",
        analyses=analyses,
        total_count=total_count,
        today_count=today_count,
        unique_ips=unique_ips,
        top_ips=top_ips,
        maintenance=maintenance
    )

@app.route("/admin/delete/<int:analysis_id>", methods=["POST"])
@admin_required
def admin_delete(analysis_id):
    """Удалить анализ."""
    conn = get_db()
    cur  = conn.cursor()
    cur.execute("DELETE FROM analyses WHERE id = ?", (analysis_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("admin_panel"))

@app.route("/admin/delete-all", methods=["POST"])
@admin_required
def admin_delete_all():
    """Удалить все анализы."""
    conn = get_db()
    cur  = conn.cursor()
    cur.execute("DELETE FROM analyses")
    conn.commit()
    conn.close()
    return redirect(url_for("admin_panel"))

@app.route("/admin/view/<int:analysis_id>")
@admin_required
def admin_view(analysis_id):
    """Просмотреть полный анализ."""
    conn = get_db()
    cur  = conn.cursor()
    cur.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,))
    row  = cur.fetchone()
    conn.close()

    if not row:
        return redirect(url_for("admin_panel"))

    result = json.loads(row["result_json"])

    # Переименовываем ключ 'items' в 'list_items' чтобы избежать
    # конфликта с встроенным методом словаря dict.items() в Jinja2
    sections_with_items = ["strengths", "weaknesses", "recommendations"]
    for section_key in sections_with_items:
        if section_key in result and "items" in result[section_key]:
            result[section_key]["list_items"] = result[section_key]["items"]

    return render_template("admin_view.html",
        analysis=row,
        result=result
    )
    
@app.route("/admin/toggle-maintenance", methods=["POST"])
@admin_required
def toggle_maintenance():
    """Переключить режим технического обслуживания."""
    conn = get_db()
    cur  = conn.cursor()
    cur.execute("SELECT value FROM settings WHERE key = 'maintenance_mode'")
    row  = cur.fetchone()
    new_value = "0" if (row and row["value"] == "1") else "1"
    cur.execute(
        "UPDATE settings SET value = ? WHERE key = 'maintenance_mode'",
        (new_value,)
    )
    conn.commit()
    conn.close()
    return redirect(url_for("admin_panel"))

# ══════════════════════════════════════════════════════════
# ОБРАБОТЧИКИ ОШИБОК
# ══════════════════════════════════════════════════════════

@app.errorhandler(404)
def page_not_found(e):
    """Кастомная страница 404."""
    return render_template("404.html"), 404

@app.errorhandler(500)
def internal_error(e):
    """Обработчик внутренней ошибки сервера."""
    return render_template("404.html", error_code=500,
        error_message="Внутренняя ошибка сервера"), 500

@app.errorhandler(503)
def service_unavailable(e):
    return render_template("maintenance.html"), 503

# ── Запуск ─────────────────────────────────────────────────
if __name__ == "__main__":
    # Инициализация базы данных при запуске
    init_db()
    print("=" * 50)
    print("  Guga AI запущен")
    print("  URL: http://127.0.0.1:5000")
    print("  Админка: http://127.0.0.1:5000/admin")
    print("  Логин: admin / password")
    print("=" * 50)
    app.run(debug=True, host="0.0.0.0", port=5000)
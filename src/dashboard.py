# =============================================================================
# dashboard.py - SIEM Enterprise Flat UI + Phân quyền (RBAC)
# Vai trò: Admin | Analyst | Viewer | Chạy: streamlit run src/dashboard.py
# =============================================================================

import os
import sqlite3
import subprocess
import sys
import json
import time
from datetime import datetime, timedelta

import pandas as pd
import streamlit as st
import plotly.express as px
import plotly.graph_objects as go

# --- Phase 2: Kiểm tra trạng thái cơ sở hạ tầng (Kafka, MinIO, PostgreSQL) ---
try:
    from kafka import KafkaConsumer
    KAFKA_AVAILABLE = True
except ImportError:
    KAFKA_AVAILABLE = False

try:
    from minio import Minio
    MINIO_AVAILABLE = True
except ImportError:
    MINIO_AVAILABLE = False

# -----------------------------------------------------------------------------
# 1. CẤU HÌNH TRANG & ĐƯỜNG DẪN
# -----------------------------------------------------------------------------
st.set_page_config(
    page_title="SIEM Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))          # D:\Lab\src
PROJECT_DIR = os.path.dirname(CURRENT_DIR)                        # D:\Lab
DB_PATH = os.path.join(PROJECT_DIR, "data", "processed", "siem_events.db")
METRICS_PATH = os.path.join(PROJECT_DIR, "data", "processed", "evaluation_metrics_final.json")
PIPELINE_SCRIPT = os.path.join(CURRENT_DIR, "pipeline.py")
ALERTER_SCRIPT = os.path.join(CURRENT_DIR, "alerter_and_storage.py")

# -----------------------------------------------------------------------------
# 2. BẢNG MÀU – Enterprise Flat UI / Clean Light
# -----------------------------------------------------------------------------
COLOR_PRIMARY = "#1e4b75"
COLOR_PRIMARY_LIGHT = "#e8eef6"
COLOR_SECONDARY = "#0ea5e9"
COLOR_SUCCESS = "#059669"
COLOR_WARNING = "#d97706"
COLOR_DANGER = "#dc2626"
COLOR_BG = "#ffffff"
COLOR_BG_ALT = "#f8fafc"
COLOR_BORDER = "#e2e8f0"
COLOR_TEXT = "#0f172a"
COLOR_TEXT_MUTED = "#64748b"

CLASS_COLOR_MAP = {
    "Normal": COLOR_SUCCESS,
    "Scan/Probe": COLOR_WARNING,
    "Real Attack": COLOR_DANGER,
}
CLASS_ORDER = ["Real Attack", "Scan/Probe", "Normal"]
CHART_PALETTE = ["#1e4b75", "#0ea5e9", "#059669", "#d97706", "#dc2626"]

# -----------------------------------------------------------------------------
# 3. PHÂN QUYỀN (RBAC)
# -----------------------------------------------------------------------------
ROLE_ADMIN = "Admin"
ROLE_ANALYST = "Analyst"
ROLE_VIEWER = "Viewer"

ROLE_HIERARCHY = {
    ROLE_ADMIN: ["Tổng quan", "Sự kiện", "Phân tích", "Cài đặt"],
    ROLE_ANALYST: ["Tổng quan", "Sự kiện", "Phân tích"],
    ROLE_VIEWER: ["Tổng quan"],
}

EXPECTED_USER = os.getenv("ADMIN_USERNAME", "admin")
EXPECTED_PASS = os.getenv("ADMIN_PASSWORD", "admin")


def fa(icon_class: str) -> str:
    return f'<i class="fa-solid {icon_class}" style="margin-right:0.4rem; vertical-align:-0.05em;"></i>'


def inject_css():
    st.markdown(
        '<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">',
        unsafe_allow_html=True,
    )
    st.markdown(
        f"""
        <style>
        #MainMenu {{visibility: hidden;}}
        footer {{visibility: hidden;}}
        header {{visibility: hidden;}}

        .stApp {{
            background-color: {COLOR_BG_ALT};
            color: {COLOR_TEXT};
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto,
                         "Helvetica Neue", Arial, sans-serif;
        }}

        .top-nav {{
            background: {COLOR_BG};
            border-bottom: 1px solid {COLOR_BORDER};
            padding: 0.75rem 1rem;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 1rem;
            margin-bottom: 1.5rem;
        }}
        .top-nav-left {{
            display: flex;
            align-items: center;
            gap: 0.75rem;
        }}
        .top-nav-brand {{
            font-size: 1.25rem;
            font-weight: 700;
            color: {COLOR_PRIMARY};
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }}
        .top-nav-subtitle {{
            font-size: 0.8rem;
            color: {COLOR_TEXT_MUTED};
            margin-top: 0.1rem;
        }}
        .top-nav-right {{
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }}

        .filter-bar {{
            background: {COLOR_BG};
            border: 1px solid {COLOR_BORDER};
            border-radius: 8px;
            padding: 1rem 1.25rem;
            margin-bottom: 1.5rem;
            display: flex;
            flex-wrap: wrap;
            gap: 1rem;
            align-items: center;
        }}
        .filter-bar-title {{
            font-size: 0.85rem;
            font-weight: 600;
            color: {COLOR_TEXT_MUTED};
            text-transform: uppercase;
            letter-spacing: 0.4px;
            margin-right: 0.75rem;
            white-space: nowrap;
        }}

        .kpi-row {{
            display: flex;
            gap: 1rem;
            margin-bottom: 1.5rem;
        }}
        .kpi-card {{
            flex: 1;
            background: {COLOR_BG};
            border: 1px solid {COLOR_BORDER};
            border-radius: 8px;
            padding: 1rem 1.25rem;
            display: flex;
            flex-direction: column;
            gap: 0.25rem;
        }}
        .kpi-card .label {{
            font-size: 0.8rem;
            font-weight: 600;
            color: {COLOR_TEXT_MUTED};
            text-transform: uppercase;
            letter-spacing: 0.3px;
        }}
        .kpi-card .value {{
            font-size: 1.875rem;
            font-weight: 800;
            color: {COLOR_TEXT};
            line-height: 1.2;
        }}
        .kpi-card .delta {{
            font-size: 0.75rem;
            font-weight: 500;
            margin-top: 0.15rem;
        }}
        .kpi-card.primary .value, .kpi-card.primary .delta {{ color: {COLOR_PRIMARY}; }}
        .kpi-card.danger .value, .kpi-card.danger .delta {{ color: {COLOR_DANGER}; }}
        .kpi-card.warning .value, .kpi-card.warning .delta {{ color: {COLOR_WARNING}; }}
        .kpi-card.success .value, .kpi-card.success .delta {{ color: {COLOR_SUCCESS}; }}

        .chart-row {{
            display: flex;
            gap: 1rem;
            margin-bottom: 1.5rem;
        }}
        .chart-card {{
            flex: 1;
            background: {COLOR_BG};
            border: 1px solid {COLOR_BORDER};
            border-radius: 8px;
            padding: 1rem 1.25rem;
            margin-bottom: 1rem;
        }}
        .chart-card .card-title {{
            font-size: 0.95rem;
            font-weight: 600;
            color: {COLOR_TEXT};
            margin-bottom: 0.75rem;
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }}

        .table-card {{
            background: {COLOR_BG};
            border: 1px solid {COLOR_BORDER};
            border-radius: 8px;
            padding: 0;
            overflow: hidden;
        }}
        .table-card .card-title {{
            font-size: 0.95rem;
            font-weight: 600;
            color: {COLOR_TEXT};
            padding: 1rem 1.25rem;
            border-bottom: 1px solid {COLOR_BORDER};
            margin: 0;
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }}

        .section-title {{
            font-size: 1rem;
            font-weight: 600;
            color: {COLOR_TEXT};
            margin: 1.5rem 0 0.75rem 0;
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }}

        .stButton > button {{
            background: {COLOR_PRIMARY};
            color: #ffffff;
            border: 1px solid {COLOR_PRIMARY};
            border-radius: 6px;
            padding: 0.5rem 1rem;
            font-weight: 500;
            font-size: 0.9rem;
            transition: all 0.15s;
        }}
        .stButton > button:hover {{ background: #16405f; border-color: #16405f; }}
        .stButton > button[kind="secondary"] {{
            background: {COLOR_BG};
            color: {COLOR_TEXT};
            border-color: {COLOR_BORDER};
        }}
        .stButton > button[kind="secondary"]:hover {{
            background: {COLOR_BG_ALT};
            border-color: {COLOR_TEXT_MUTED};
        }}

        .stTextInput > div > div > input,
        .stSelectbox > div > div,
        .stMultiSelect > div > div {{
            background: {COLOR_BG};
            border: 1px solid {COLOR_BORDER};
            border-radius: 6px;
            color: {COLOR_TEXT};
        }}
        .stTextInput > div > div > input:focus,
        .stSelectbox > div > div:focus-within,
        .stMultiSelect > div > div:focus-within {{
            border-color: {COLOR_PRIMARY};
            box-shadow: 0 0 0 3px rgba(30, 75, 117, 0.1);
        }}

        .stTabs [data-baseweb="tab-list"] {{
            gap: 0;
            background: transparent;
            border-bottom: 1px solid {COLOR_BORDER};
        }}
        .stTabs [data-baseweb="tab"] {{
            background: transparent;
            color: {COLOR_TEXT_MUTED};
            font-weight: 500;
            border: none;
            border-bottom: 2px solid transparent;
            padding: 0.75rem 1rem;
        }}
        .stTabs [data-baseweb="tab"][aria-selected="true"] {{
            color: {COLOR_PRIMARY};
            border-bottom: 2px solid {COLOR_PRIMARY};
        }}

        .mono {{
            font-family: ui-monospace, SFMono-Regular, "SF Mono", Consolas,
                       "Liberation Mono", monospace;
            font-size: 0.85rem;
        }}

        .empty-state {{
            background: {COLOR_BG};
            border: 1px solid {COLOR_BORDER};
            border-radius: 8px;
            padding: 3rem 1rem;
            text-align: center;
            color: {COLOR_TEXT_MUTED};
        }}
        .role-badge {{
            display: inline-block;
            padding: 0.2rem 0.6rem;
            border-radius: 4px;
            font-size: 0.75rem;
            font-weight: 600;
            color: #fff;
            background: {COLOR_PRIMARY};
            margin-left: 0.5rem;
        }}
        .role-badge.admin {{ background: {COLOR_DANGER}; }}
        .role-badge.analyst {{ background: {COLOR_SECONDARY}; }}
        .role-badge.viewer {{ background: {COLOR_TEXT_MUTED}; }}
        </style>
        """,
        unsafe_allow_html=True,
    )


# -----------------------------------------------------------------------------
# 4. HÀM TIỆN ÍCH
# -----------------------------------------------------------------------------
def load_data_from_db():
    if not os.path.exists(DB_PATH):
        return pd.DataFrame()
    conn = sqlite3.connect(DB_PATH)
    df = pd.read_sql_query(
        "SELECT * FROM security_events ORDER BY timestamp_utc DESC", conn
    )
    conn.close()
    return df


def load_metrics():
    if not os.path.exists(METRICS_PATH):
        return None
    with open(METRICS_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def run_pipeline():
    with st.spinner("Đang chuẩn hóa và phân loại log..."):
        subprocess.run([sys.executable, PIPELINE_SCRIPT], check=True)
        subprocess.run([sys.executable, ALERTER_SCRIPT], check=True)
    st.success("Đã cập nhật dữ liệu mới nhất!")
    st.rerun()


def kpi_card(title, value, delta=None, card_type="primary"):
    type_class = {
        "primary": "primary",
        "danger": "danger",
        "warning": "warning",
        "success": "success",
    }.get(card_type, "primary")
    delta_html = f'<div class="delta">{delta}</div>' if delta else ""
    st.markdown(
        f"""
        <div class="kpi-card {type_class}">
            <div class="label">{title}</div>
            <div class="value">{value}</div>
            {delta_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_login():
    st.markdown(
        '<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">',
        unsafe_allow_html=True,
    )
    st.markdown(
        f"""
        <style>
        /* Ẩn phần mặc định của Streamlit trên trang login */
        #MainMenu {{visibility: hidden;}}
        footer {{visibility: hidden;}}
        header {{visibility: hidden;}}

        /* Nền trang login */
        .stApp {{
            background-color: {COLOR_BG_ALT};
        }}

        /* Card đăng nhập */
        .login-card {{
            background: {COLOR_BG};
            border: 1px solid {COLOR_BORDER};
            border-radius: 10px;
            padding: 2rem 1.5rem;
            max-width: 380px;
            margin: 0 auto;
            box-shadow: 0 4px 20px rgba(0,0,0,0.08);
        }}

        .login-brand {{
            text-align: center;
            margin-bottom: 1.5rem;
        }}

        .login-brand-icon {{
            font-size: 2rem;
            color: {COLOR_PRIMARY};
            margin-bottom: 0.5rem;
        }}

        .login-brand-title {{
            font-size: 1.5rem;
            font-weight: 700;
            color: {COLOR_TEXT};
            margin: 0;
        }}

        .login-brand-subtitle {{
            font-size: 0.85rem;
            color: {COLOR_TEXT_MUTED};
            margin-top: 0.25rem;
        }}

        /* Nhãn input */
        .input-label {{
            font-size: 0.8rem;
            font-weight: 600;
            color: {COLOR_TEXT_MUTED};
            text-transform: uppercase;
            letter-spacing: 0.3px;
            margin-bottom: 0.4rem;
            display: block;
            margin-top: 0.5rem;
        }}

        /* Nút đăng nhập */
        .stButton > button {{
            width: 100%;
            margin-top: 1rem;
        }}

        /* Footer info */
        .login-footer {{
            margin-top: 1.25rem;
            text-align: center;
            font-size: 0.8rem;
            color: {COLOR_TEXT_MUTED};
        }}

        .error-msg {{
            background: #fef2f2;
            border: 1px solid #fecaca;
            color: {COLOR_DANGER};
            padding: 0.75rem 1rem;
            border-radius: 6px;
            margin: 0.5rem 0;
            font-size: 0.85rem;
            text-align: center;
        }}

        .success-msg {{
            background: #f0fdf4;
            border: 1px solid #bbf7d0;
            color: {COLOR_SUCCESS};
            padding: 0.75rem 1rem;
            border-radius: 6px;
            margin: 0.5rem 0;
            font-size: 0.85rem;
            text-align: center;
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )

    # Dùng st.columns để căn giữa form (Streamlit không hỗ trợ flexbox centering tốt)
    col_left, col_center, col_right = st.columns([1, 2, 1])

    with col_center:
        st.markdown('<div class="login-card">', unsafe_allow_html=True)

        # Brand
        st.markdown(
            f"""
            <div class="login-brand">
                <div class="login-brand-icon">{fa("fa-shield-halved")}</div>
                <div class="login-brand-title">SIEM<span style="color:{COLOR_PRIMARY};">Admin</span></div>
                <div class="login-brand-subtitle">Hệ thống Giám sát &amp; Phân loại Log</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        # Form fields
        st.markdown(
            '<label class="input-label">{}</label>'.format(fa("fa-user") + " Tài khoản"),
            unsafe_allow_html=True,
        )
        username = st.text_input("", key="login_user", placeholder="admin", label_visibility="collapsed")

        st.markdown(
            '<label class="input-label">{}</label>'.format(fa("fa-lock") + " Mật khẩu"),
            unsafe_allow_html=True,
        )
        password = st.text_input("", type="password", key="login_pass", placeholder="••••••••", label_visibility="collapsed")

        # Login button
        login_clicked = st.button("Đăng nhập", key="login_btn", use_container_width=True)

        # Handle login
        if login_clicked:
            if username == EXPECTED_USER and password == EXPECTED_PASS:
                st.session_state["authenticated"] = True
                st.session_state["user_role"] = ROLE_ADMIN
                st.session_state["username"] = username
                st.rerun()
            else:
                st.markdown(
                    '<div class="error-msg">{}</div>'.format(fa("fa-triangle-exclamation") + " Tên đăng nhập hoặc mật khẩu không đúng."),
                    unsafe_allow_html=True,
                )

        # Footer info
        st.markdown(
            f"""
            <div class="login-footer">
                Mặc định: <b>{EXPECTED_USER}</b> / <b>{EXPECTED_PASS}</b><br>
                <span style="font-size:0.75rem;">Có thể đổi bằng ADMIN_USERNAME và ADMIN_PASSWORD trong .env</span>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.markdown('</div>', unsafe_allow_html=True)


# -----------------------------------------------------------------------------
# 5. TOP NAVIGATION & FILTERS
# -----------------------------------------------------------------------------
def render_top_nav():
    role = st.session_state.get("user_role", ROLE_VIEWER)
    role_css = role.lower()

    col_logo, col_action1, col_action2 = st.columns([4, 1, 1])
    with col_logo:
        st.markdown(
            f"""
            <div class="top-nav">
                <div class="top-nav-left">
                    <div class="top-nav-brand">{fa("fa-shield-halved")}SIEM<span style="color:#64748b;">Lab</span></div>
                    <div class="top-nav-subtitle">
                        Hệ thống Giám sát &amp; Phân loại Log
                        <span class="role-badge {role_css}">{role}</span>
                    </div>
                </div>
                <div class="top-nav-right"></div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col_action1:
        if st.button("Cập nhật Dữ liệu", key="top_refresh", use_container_width=True):
            run_pipeline()
    with col_action2:
        if st.button("Đăng xuất", key="top_logout", use_container_width=True):
            st.session_state["authenticated"] = False
            st.session_state.pop("user_role", None)
            st.session_state.pop("username", None)
            st.rerun()


def render_filters(df):
    st.markdown('<div class="filter-bar">', unsafe_allow_html=True)
    st.markdown('<div class="filter-bar-title">Bộ lọc</div>', unsafe_allow_html=True)

    f1, f2, f3, f4 = st.columns([2.2, 2.2, 2.6, 1])

    with f1:
        selected_classes = st.multiselect(
            "Lớp phân loại",
            options=CLASS_ORDER,
            default=CLASS_ORDER,
            label_visibility="collapsed",
        )
    with f2:
        node_opts = sorted(df["source_node"].unique().tolist()) if not df.empty else []
        selected_nodes = st.multiselect(
            "Thiết bị nguồn",
            options=node_opts,
            default=node_opts,
            label_visibility="collapsed",
        )
    with f3:
        search_ip = st.text_input(
            "Tìm theo IP nguồn",
            placeholder="VD: 10.0.30.10",
            label_visibility="collapsed",
        )
    with f4:
        st.write("")
        st.write("")

    st.markdown("</div>", unsafe_allow_html=True)

    filtered_df = df[
        (df["predicted_class"].isin(selected_classes)) &
        (df["source_node"].isin(selected_nodes))
    ]
    if search_ip.strip():
        filtered_df = filtered_df[
            filtered_df["src_ip"].str.contains(search_ip.strip(), na=False)
        ]
    return filtered_df


# -----------------------------------------------------------------------------
# 5.5. TRẠNG THÁI CƠ SỞ HẠ TẦNG (PHASE 2)
# -----------------------------------------------------------------------------
def check_kafka_status():
    """Kiểm tra kết nối Kafka."""
    if not KAFKA_AVAILABLE:
        return False, "Thư viện kafka-python chưa cài"
    try:
        bootstrap = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
        consumer = KafkaConsumer(
            bootstrap_servers=[bootstrap],
            consumer_timeout_ms=2000,
        )
        consumer.close()
        return True, "Kết nối thành công"
    except Exception as e:
        return False, f"Lỗi: {str(e)[:60]}"


def check_minio_status():
    """Kiểm tra kết nối MinIO."""
    if not MINIO_AVAILABLE:
        return False, "Thư viện minio chưa cài"
    try:
        from minio import Minio
        client = Minio(
            f"{os.getenv('MINIO_ENDPOINT', 'localhost')}:{os.getenv('MINIO_PORT', '9000')}",
            access_key=os.getenv("MINIO_ACCESS_KEY", "minioadmin"),
            secret_key=os.getenv("MINIO_SECRET_KEY", "minioadmin"),
            secure=False,
        )
        buckets = list(client.list_buckets())
        return True, f"{len(buckets)} bucket"
    except Exception as e:
        return False, f"Lỗi: {str(e)[:60]}"


def check_postgres_status():
    """Kiểm tra kết nối PostgreSQL."""
    try:
        from src.db import get_cursor
        with get_cursor() as cur:
            cur.execute("SELECT 1")
            cur.fetchone()
        return True, "Kết nối thành công"
    except Exception as e:
        return False, f"Lỗi: {str(e)[:60]}"


def render_infrastructure_status():
    """Hiển thị thẻ trạng thái cơ sở hạ tầng (Phase 2)."""
    kafka_ok, kafka_msg = check_kafka_status()
    minio_ok, minio_msg = check_minio_status()
    pg_ok, pg_msg = check_postgres_status()

    st.markdown('<div class="section-title">🏗️ Trạng thái Cơ sở Hạ tầng</div>', unsafe_allow_html=True)

    col1, col2, col3 = st.columns(3)
    with col1:
        status_color = COLOR_SUCCESS if kafka_ok else COLOR_DANGER
        status_text = "HOẠT ĐỘNG" if kafka_ok else "NGAT KẾT NỐI"
        st.markdown(
            f"""
            <div class="kpi-card {'success' if kafka_ok else 'danger'}">
                <div class="label">📨 Apache Kafka</div>
                <div class="value" style="font-size:1.2rem;">{status_text}</div>
                <div class="delta" style="color:{status_color};">{kafka_msg}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col2:
        status_color = COLOR_SUCCESS if minio_ok else COLOR_DANGER
        status_text = "HOẠT ĐỘNG" if minio_ok else "NGAT KẾT NỐI"
        st.markdown(
            f"""
            <div class="kpi-card {'success' if minio_ok else 'danger'}">
                <div class="label">📦 MinIO (Cold Storage)</div>
                <div class="value" style="font-size:1.2rem;">{status_text}</div>
                <div class="delta" style="color:{status_color};">{minio_msg}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col3:
        status_color = COLOR_SUCCESS if pg_ok else COLOR_DANGER
        status_text = "HOẠT ĐỘNG" if pg_ok else "NGAT KẾT NỐI"
        st.markdown(
            f"""
            <div class="kpi-card {'success' if pg_ok else 'danger'}">
                <div class="label">🐘 PostgreSQL (Hot Storage)</div>
                <div class="value" style="font-size:1.2rem;">{status_text}</div>
                <div class="delta" style="color:{status_color};">{pg_msg}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown(
        '<div style="color:#64748b; font-size:0.85rem; margin-top:0.5rem;">'
        '<b>Kiến trúc Phase 2:</b> Collector → Kafka (Buffer) → Stream Processor → '
        'PostgreSQL (Hot: chỉ cảnh báo) + MinIO (Cold: raw log đầy đủ)</div>',
        unsafe_allow_html=True,
    )


# -----------------------------------------------------------------------------
# 6. CÁC TRANG
# -----------------------------------------------------------------------------
def page_overview(df, metrics):
    st.markdown(f'<div class="section-title">{fa("fa-chart-bar")}Bảng Điều Khiển</div>', unsafe_allow_html=True)
    st.markdown(
        '<div style="color:#64748b; font-size:0.9rem; margin-bottom:1rem;">'
        'Giám sát tập trung: MikroTik CHR Firewall · Ubuntu Web/SSH · Windows 10 Sysmon</div>',
        unsafe_allow_html=True,
    )

    # --- Trạng thái cơ sở hạ tầng (Phase 2) ---
    render_infrastructure_status()
    st.markdown("<br>", unsafe_allow_html=True)

    total_events = len(df)
    normal_cnt = len(df[df["predicted_class"] == "Normal"])
    scan_cnt = len(df[df["predicted_class"] == "Scan/Probe"])
    attack_cnt = len(df[df["predicted_class"] == "Real Attack"])
    pct_normal = f"{normal_cnt/total_events*100:.1f}%" if total_events else "0%"

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        kpi_card("Tổng sự kiện", f"{total_events:,}", card_type="primary")
    with col2:
        kpi_card("Tấn công thật", f"{attack_cnt:,}", delta="Mức cao", card_type="danger")
    with col3:
        kpi_card("Dò quét", f"{scan_cnt:,}", delta="Mức trung bình", card_type="warning")
    with col4:
        kpi_card("Bình thường", f"{normal_cnt:,}", delta=pct_normal, card_type="success")

    st.markdown('<div class="chart-row">', unsafe_allow_html=True)
    col_chart1, col_chart2 = st.columns(2)

    with col_chart1:
        st.markdown(
            f'<div class="chart-card">'
            f'<div class="card-title">{fa("fa-chart-pie")}Phân bố sự kiện theo lớp</div>',
            unsafe_allow_html=True,
        )
        class_counts = (
            df["predicted_class"]
            .value_counts()
            .reindex(CLASS_ORDER)
            .fillna(0)
        )
        fig_pie = px.pie(
            values=class_counts.values,
            names=class_counts.index,
            color=class_counts.index,
            color_discrete_map=CLASS_COLOR_MAP,
            hole=0.55,
        )
        fig_pie.update_traces(textposition="inside", textinfo="percent+label")
        fig_pie.update_layout(
            showlegend=True,
            legend=dict(orientation="h", yanchor="bottom", y=-0.15, xanchor="center", x=0.5, font=dict(size=11)),
            margin=dict(t=10, b=10, l=10, r=10),
            paper_bgcolor="#ffffff",
            plot_bgcolor="#ffffff",
            font=dict(size=12),
        )
        st.plotly_chart(fig_pie, use_container_width=True)
        st.markdown("</div>", unsafe_allow_html=True)

    with col_chart2:
        st.markdown(
            f'<div class="chart-card">'
            f'<div class="card-title">{fa("fa-chart-bar")}Sự kiện theo thiết bị nguồn</div>',
            unsafe_allow_html=True,
        )
        node_counts = df["source_node"].value_counts()
        fig_bar = px.bar(
            x=node_counts.index,
            y=node_counts.values,
            color=node_counts.index,
            color_discrete_sequence=CHART_PALETTE,
        )
        fig_bar.update_traces(texttemplate="%{y}", textposition="outside")
        fig_bar.update_layout(
            showlegend=False,
            xaxis_title="Thiết bị",
            yaxis_title="Số sự kiện",
            margin=dict(t=10, b=50, l=40, r=10),
            paper_bgcolor="#ffffff",
            plot_bgcolor="#ffffff",
            xaxis=dict(showgrid=False, linecolor=COLOR_BORDER),
            yaxis=dict(showgrid=True, gridcolor="#f1f5f9", linecolor=COLOR_BORDER),
        )
        st.plotly_chart(fig_bar, use_container_width=True)
        st.markdown("</div>", unsafe_allow_html=True)

    st.markdown("</div>", unsafe_allow_html=True)

    st.markdown(f'<div class="section-title">{fa("fa-triangle-exclamation")}Sự kiện gần đây</div>', unsafe_allow_html=True)
    recent_df = df.head(10)

    def highlight_row(row):
        cls = row["predicted_class"]
        if cls == "Real Attack":
            return ["background-color: #fef2f2; color: #dc2626; font-weight: 600"] * len(row)
        elif cls == "Scan/Probe":
            return ["background-color: #fffbeb; color: #d97706; font-weight: 600"] * len(row)
        return [""] * len(row)

    display_cols = [
        c for c in [
            "timestamp_utc", "source_node", "log_type", "src_ip",
            "dst_ip", "dst_port", "predicted_class", "confidence", "reason"
        ] if c in df.columns
    ]
    st.dataframe(
        recent_df[display_cols].style.apply(highlight_row, axis=1),
        use_container_width=True,
        height=320,
        hide_index=True,
    )


def page_events(df, filtered_df):
    st.markdown(f'<div class="section-title">{fa("fa-list")}Quản lý Sự kiện</div>', unsafe_allow_html=True)
    st.markdown(
        f'<div style="color:#64748b; font-size:0.9rem; margin-bottom:1rem;">'
        f'Hiển thị {len(filtered_df):,} bản ghi sau khi lọc</div>',
        unsafe_allow_html=True,
    )

    display_cols = [
        c for c in [
            "timestamp_utc", "source_node", "log_type", "src_ip", "src_port",
            "dst_ip", "dst_port", "user", "action", "status", "uri",
            "predicted_class", "confidence", "reason", "raw_message"
        ] if c in df.columns
    ]

    def highlight_severity(row):
        cls = row["predicted_class"]
        if cls == "Real Attack":
            return ["background-color: #fef2f2; color: #dc2626; font-weight: 600"] * len(row)
        elif cls == "Scan/Probe":
            return ["background-color: #fffbeb; color: #d97706; font-weight: 600"] * len(row)
        return [""] * len(row)

    st.markdown('<div class="table-card">', unsafe_allow_html=True)
    st.markdown(f'<div class="card-title">{fa("fa-file-lines")}Danh sách sự kiện chi tiết</div>', unsafe_allow_html=True)
    st.dataframe(
        filtered_df[display_cols].style.apply(highlight_severity, axis=1),
        use_container_width=True,
        height=520,
        hide_index=True,
    )
    st.markdown("</div>", unsafe_allow_html=True)


def page_analytics(df, metrics):
    st.markdown(f'<div class="section-title">{fa("fa-chart-line")}Phân tích Hiệu năng</div>', unsafe_allow_html=True)

    if metrics is None:
        st.markdown(
            '<div class="empty-state">'
            f'{fa("fa-triangle-exclamation")} Chưa có file metrics.<br>'
            'Hãy chạy pipeline trước để tạo <span class="mono">evaluation_metrics_final.json</span>.'
            '</div>',
            unsafe_allow_html=True,
        )
        return

    class_metrics = metrics.get("class_metrics", {})
    cm = metrics.get("confusion_matrix", {})

    col1, col2 = st.columns(2)
    with col1:
        st.markdown(f'<div class="chart-card">'
                    f'<div class="card-title">{fa("fa-bullseye")}Precision / Recall / F1-Score</div>',
                    unsafe_allow_html=True)
        classes = []
        precisions = []
        recalls = []
        f1s = []
        for c in CLASS_ORDER:
            if c in class_metrics:
                classes.append(c)
                precisions.append(class_metrics[c]["Precision"])
                recalls.append(class_metrics[c]["Recall"])
                f1s.append(class_metrics[c]["F1_Score"])

        fig = go.Figure()
        fig.add_trace(go.Bar(name="Precision", x=classes, y=precisions, marker_color=COLOR_PRIMARY))
        fig.add_trace(go.Bar(name="Recall", x=classes, y=recalls, marker_color=COLOR_SECONDARY))
        fig.add_trace(go.Bar(name="F1-Score", x=classes, y=f1s, marker_color=COLOR_SUCCESS))
        fig.update_layout(
            barmode="group",
            yaxis=dict(range=[0, 105], title="Điểm (%)", showgrid=True, gridcolor="#f1f5f9"),
            xaxis=dict(showgrid=False, linecolor=COLOR_BORDER),
            margin=dict(t=10, b=50, l=40, r=10),
            paper_bgcolor="#ffffff",
            plot_bgcolor="#ffffff",
            legend=dict(orientation="h", yanchor="bottom", y=-0.2, xanchor="center", x=0.5, font=dict(size=11)),
        )
        st.plotly_chart(fig, use_container_width=True)
        st.markdown("</div>", unsafe_allow_html=True)

    with col2:
        st.markdown(f'<div class="chart-card">'
                    f'<div class="card-title">{fa("fa-shuffle")}Confusion Matrix</div>',
                    unsafe_allow_html=True)
        labels = CLASS_ORDER
        matrix = [[cm.get(actual, {}).get(pred, 0) for pred in labels] for actual in labels]
        fig_cm = go.Figure(
            data=go.Heatmap(
                z=matrix,
                x=labels,
                y=labels,
                colorscale=[[0, "#ffffff"], [1, COLOR_PRIMARY]],
                showscale=False,
            )
        )
        max_val = max(map(max, matrix)) if matrix else 1
        for i in range(len(labels)):
            for j in range(len(labels)):
                fig_cm.add_annotation(
                    x=labels[j], y=labels[i], text=str(matrix[i][j]), showarrow=False,
                    font=dict(
                        color="white" if matrix[i][j] > max_val / 2 else COLOR_TEXT,
                        size=13,
                    ),
                )
        fig_cm.update_layout(
            xaxis_title="Dự đoán",
            yaxis_title="Thực tế",
            xaxis=dict(showgrid=False, linecolor=COLOR_BORDER),
            yaxis=dict(showgrid=False, linecolor=COLOR_BORDER),
            margin=dict(t=10, b=50, l=40, r=10),
            paper_bgcolor="#ffffff",
            plot_bgcolor="#ffffff",
        )
        st.plotly_chart(fig_cm, use_container_width=True)
        st.markdown("</div>", unsafe_allow_html=True)

    col3, col4 = st.columns(2)
    with col3:
        st.markdown(f'<div class="chart-card">'
                    f'<div class="card-title">{fa("fa-chart-bar")}Macro F1-Score</div>',
                    unsafe_allow_html=True)
        macro_f1 = metrics.get("macro_f1_percent", 0)
        st.markdown(
            f"""
            <div class="kpi-card success" style="text-align:center;">
                <div class="label">Macro F1-Score</div>
                <div class="value" style="font-size:2.25rem;">{macro_f1}%</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.markdown("</div>", unsafe_allow_html=True)

    with col4:
        st.markdown(f'<div class="chart-card">'
                    f'<div class="card-title">{fa("fa-bolt")}Throughput</div>',
                    unsafe_allow_html=True)
        eps = metrics.get("throughput_eps", 0)
        elapsed = metrics.get("elapsed_seconds", 0)
        st.markdown(
            f"""
            <div class="kpi-card primary" style="text-align:center;">
                <div class="label">Sự kiện / giây</div>
                <div class="value" style="font-size:2.25rem;">{eps:,.0f}</div>
                <div class="delta">Thời gian xử lý: {elapsed:.3f}s</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.markdown("</div>", unsafe_allow_html=True)


def page_settings():
    st.markdown(f'<div class="section-title">{fa("fa-gear")}Cài Hệ Thống</div>', unsafe_allow_html=True)

    st.markdown('<div class="chart-card">', unsafe_allow_html=True)
    st.markdown(f'<div class="card-title">{fa("fa-envelope")}Cấu hình Email (Gmail SMTP)</div>', unsafe_allow_html=True)

    current_sender = os.getenv("SIEM_SENDER_EMAIL", "")
    current_app_password = os.getenv("SIEM_APP_PASSWORD", "")
    current_receiver = os.getenv("SIEM_RECEIVER_EMAIL", "")
    current_enable = os.getenv("ENABLE_REAL_EMAIL", "False") == "True"

    col_e1, col_e2 = st.columns(2)
    with col_e1:
        new_sender = st.text_input("Email người gửi", value=current_sender, key="env_sender", placeholder="your_email@gmail.com")
        new_receiver = st.text_input("Email nhận thông báo", value=current_receiver, key="env_receiver", placeholder="your_email@gmail.com")
    with col_e2:
        new_app_password = st.text_input("App Password", value=current_app_password, type="password", key="env_app_password", placeholder="xxxx xxxx xxxx xxxx")
        new_enable = st.checkbox("Bật gửi email thật", value=current_enable, key="env_enable")

    st.caption(
        "Sử dụng **App Password** (tạo tại Google Account > Security > 2-Step Verification > App passwords), "
        "không dùng mật khẩu đăng nhập Gmail thường."
    )

    if st.button("Lưu cấu hình Email", key="save_email_config", use_container_width=True):
        env_path = os.path.join(PROJECT_DIR, ".env")

        def set_env_line(lines, key, value):
            found = False
            for i, line in enumerate(lines):
                if line.strip().startswith(f"{key}="):
                    lines[i] = f"{key}={value}\n"
                    found = True
                    break
            if not found:
                lines.append(f"{key}={value}\n")
            return lines

        if os.path.exists(env_path):
            with open(env_path, "r", encoding="utf-8") as f:
                env_lines = f.readlines()
        else:
            env_lines = []

        env_lines = set_env_line(env_lines, "SIEM_SENDER_EMAIL", new_sender)
        env_lines = set_env_line(env_lines, "SIEM_APP_PASSWORD", new_app_password)
        env_lines = set_env_line(env_lines, "SIEM_RECEIVER_EMAIL", new_receiver)
        env_lines = set_env_line(env_lines, "ENABLE_REAL_EMAIL", "True" if new_enable else "False")

        with open(env_path, "w", encoding="utf-8") as f:
            f.writelines(env_lines)

        os.environ["SIEM_SENDER_EMAIL"] = new_sender
        os.environ["SIEM_APP_PASSWORD"] = new_app_password
        os.environ["SIEM_RECEIVER_EMAIL"] = new_receiver
        os.environ["ENABLE_REAL_EMAIL"] = "True" if new_enable else "False"

        st.success("Đã lưu cấu hình Email vào .env!")
        st.info("Vui lòng khởi động lại dashboard để cấu hình mới có hiệu lực.")

    st.markdown("</div>", unsafe_allow_html=True)

    st.markdown('<div class="chart-card">', unsafe_allow_html=True)
    st.markdown(f'<div class="card-title">{fa("fa-folder")}Đường dẫn dữ liệu</div>', unsafe_allow_html=True)
    st.code(f"DB: {DB_PATH}")
    st.code(f"Metrics: {METRICS_PATH}")
    st.code(f"Pipeline: {PIPELINE_SCRIPT}")
    st.code(f"Alerter: {ALERTER_SCRIPT}")
    st.markdown("</div>", unsafe_allow_html=True)

    st.markdown('<div class="chart-card">', unsafe_allow_html=True)
    st.markdown(f'<div class="card-title">{fa("fa-tools")}Hoạt động</div>', unsafe_allow_html=True)
    col_a, col_b = st.columns(2)
    with col_a:
        if st.button("Chạy lại Pipeline", key="settings_pipeline", use_container_width=True):
            run_pipeline()
    with col_b:
        st.button("Xuất báo cáo (sắp ra mắt)", key="settings_export", use_container_width=True, disabled=True)
    st.markdown("</div>", unsafe_allow_html=True)

    st.markdown(f'<div class="chart-card">'
                f'<div class="card-title">{fa("fa-circle-info")}Thông tin</div>',
                unsafe_allow_html=True)
    st.markdown("""
    - **Phiên bản:** SIEM Lab v2.0 (Giai đoạn 2)  
    - **Framework:** Streamlit + Plotly  
    - **Mô hình:** Phân loại 3 lớp (Normal / Scan/Probe / Real Attack)  
    - **Nguồn log:** MikroTik CHR, Ubuntu Web/SSH, Windows 10 Sysmon  
    - **Kiến trúc:** Collector → Kafka → Stream Processor → PostgreSQL (Hot) + MinIO (Cold)  
    - **Hot Storage:** Chỉ lưu cảnh báo (Real Attack / Scan/Probe) vào PostgreSQL  
    - **Cold Storage:** Raw log đầy đủ vào MinIO (S3-compatible)  
    """)
    st.markdown("</div>", unsafe_allow_html=True)

    st.markdown('<div class="chart-card">', unsafe_allow_html=True)
    st.markdown(f'<div class="card-title">{fa("fa-server")}Kiến trúc Hệ thống</div>', unsafe_allow_html=True)
    st.markdown("""
```
┌─────────────┐     ┌─────────┐     ┌─────────────────┐     ┌─────────────┐
│ Thiết bị    │────▶│ Kafka   │────▶│ Stream Processor│────▶│ PostgreSQL  │
│ (MikroTik,  │     │ (Buffer)│     │ (Flink/Spark)   │     │ (Hot: Alert)│
│ Ubuntu, Win)│     │ syslog  │     │                 │     │             │
└─────────────┘     └─────────┘     └─────────────────┘     └─────────────┘
                                                     │
                                                     ▼
                                              ┌─────────────┐
                                              │   MinIO     │
                                              │ (Cold: Raw) │
                                              └─────────────┘
```
    """)
    st.markdown("</div>", unsafe_allow_html=True)


# -----------------------------------------------------------------------------
# 7. CHẠY CHÍNH
# -----------------------------------------------------------------------------
def main():
    inject_css()

    if not st.session_state.get("authenticated", False):
        render_login()
        st.stop()

    render_top_nav()

    df = load_data_from_db()
    filtered_df = render_filters(df)

    metrics = load_metrics()

    if df.empty:
        st.markdown(
            f"""
            <div class="empty-state">
                {fa("fa-triangle-exclamation")} Chưa có dữ liệu<br>
                <span style="font-size:0.9rem; margin-top:0.5rem; display:block;">
                    Vui lòng bấm nút "<b>Cập nhật Dữ liệu</b>" ở trên cùng
                    để chạy pipeline và tạo CSDL.
                </span>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.stop()

    role = st.session_state.get("user_role", ROLE_VIEWER)
    allowed_tabs = ROLE_HIERARCHY.get(role, ["Tổng quan"])

    # Lọc tabs theo quyền
    all_tabs = ["Tổng quan", "Sự kiện", "Phân tích", "Cài đặt"]
    visible_tabs = [t for t in all_tabs if t in allowed_tabs]
    tabs = st.tabs(visible_tabs)

    tab_map = {
        "Tổng quan": lambda: page_overview(df, metrics),
        "Sự kiện": lambda: page_events(df, filtered_df),
        "Phân tích": lambda: page_analytics(df, metrics),
        "Cài đặt": lambda: page_settings(),
    }

    for tab, name in zip(tabs, visible_tabs):
        with tab:
            tab_map[name]()


if __name__ == "__main__":
    main()

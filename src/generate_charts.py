# =============================================================================
# generate_charts.py - Vẽ 3 biểu đồ đánh giá từ evaluation_metrics_final.json
# Lưu kết quả vào docs/charts/ (3 file PNG)
# =============================================================================

import os
import json

import matplotlib
matplotlib.use("Agg")  # Dùng backend không cần giao diện
import matplotlib.pyplot as plt
import numpy as np

# -------------------------------------------------------------
# Đường dẫn
# -------------------------------------------------------------
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))      # D:\Lab\src
PROJECT_DIR = os.path.dirname(CURRENT_DIR)                    # D:\Lab
METRICS_PATH = os.path.join(PROJECT_DIR, "data", "processed", "evaluation_metrics_final.json")
CHARTS_DIR = os.path.join(PROJECT_DIR, "docs", "charts")
os.makedirs(CHARTS_DIR, exist_ok=True)

# Màu sắc đều đẹp
COLORS = {
    "Normal": "#2ecc71",
    "Scan/Probe": "#f1c40f",
    "Real Attack": "#e74c3c",
}
CLASS_ORDER = ["Normal", "Scan/Probe", "Real Attack"]


def load_metrics(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def chart_class_distribution(metrics, out_path):
    """Biểu đồ 1: Phân bố số lượng sự kiện theo lớp thực tế (Actual)."""
    cm = metrics["confusion_matrix"]
    labels = CLASS_ORDER
    actual_counts = [sum(cm[c].values()) for c in labels]

    fig, ax = plt.subplots(figsize=(7, 5))
    bars = ax.bar(labels, actual_counts,
                  color=[COLORS[c] for c in labels],
                  edgecolor="black", linewidth=0.8)
    ax.set_title("Phân bố sự kiện theo lớp thực tế (Actual Class Distribution)",
                 fontsize=12, fontweight="bold", pad=15)
    ax.set_ylabel("Số lượng sự kiện", fontsize=11)
    ax.set_xlabel("Lớp phân loại", fontsize=11)
    ax.grid(axis="y", linestyle="--", alpha=0.6)

    for bar, cnt in zip(bars, actual_counts):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 2,
                str(cnt), ha="center", va="bottom", fontsize=11, fontweight="bold")

    plt.tight_layout()
    plt.savefig(out_path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    print(f"[OK] Đã lưu: {out_path}")


def chart_precision_recall_f1(metrics, out_path):
    """Biểu đồ 2: So sánh Precision / Recall / F1 theo từng lớp."""
    class_metrics = metrics["class_metrics"]
    labels = CLASS_ORDER

    precision = [class_metrics[c]["Precision"] for c in labels]
    recall = [class_metrics[c]["Recall"] for c in labels]
    f1 = [class_metrics[c]["F1_Score"] for c in labels]

    x = np.arange(len(labels))
    width = 0.25

    fig, ax = plt.subplots(figsize=(8, 5))
    b1 = ax.bar(x - width, precision, width, label="Precision", color="#3498db", edgecolor="black")
    b2 = ax.bar(x, recall, width, label="Recall", color="#9b59b6", edgecolor="black")
    b3 = ax.bar(x + width, f1, width, label="F1-Score", color="#e67e22", edgecolor="black")

    ax.set_title("Chi số đánh giá theo lớp (Precision / Recall / F1-Score)",
                 fontsize=12, fontweight="bold", pad=15)
    ax.set_ylabel("Điểm (%)", fontsize=11)
    ax.set_xlabel("Lớp phân loại", fontsize=11)
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylim(0, 105)
    ax.legend()
    ax.grid(axis="y", linestyle="--", alpha=0.6)

    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            ax.text(bar.get_x() + bar.get_width() / 2, h + 1,
                    f"{h:.1f}%", ha="center", va="bottom", fontsize=9, fontweight="bold")

    plt.tight_layout()
    plt.savefig(out_path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    print(f"[OK] Đã lưu: {out_path}")


def chart_confusion_matrix(metrics, out_path):
    """Biểu đồ 3: Confusion matrix dạng heatmap."""
    cm = metrics["confusion_matrix"]
    labels = CLASS_ORDER

    matrix = [[cm[actual][pred] for pred in labels] for actual in labels]

    fig, ax = plt.subplots(figsize=(7, 6))
    im = ax.imshow(matrix, interpolation="nearest", cmap="Blues")
    ax.figure.colorbar(im, ax=ax)

    ax.set_xticks(np.arange(len(labels)))
    ax.set_yticks(np.arange(len(labels)))
    ax.set_xticklabels(labels, fontsize=11)
    ax.set_yticklabels(labels, fontsize=11)
    ax.set_xlabel("Dự đoán (Predicted)", fontsize=11, labelpad=10)
    ax.set_ylabel("Thực tế (Actual)", fontsize=11, labelpad=10)
    ax.set_title("Confusion Matrix", fontsize=12, fontweight="bold", pad=15)

    # Ghi số vào mỗi ô
    thresh = np.max(matrix) / 2.0
    for i in range(len(labels)):
        for j in range(len(labels)):
            ax.text(j, i, str(matrix[i][j]),
                    ha="center", va="center",
                    color="white" if matrix[i][j] > thresh else "black",
                    fontsize=12, fontweight="bold")

    plt.tight_layout()
    plt.savefig(out_path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    print(f"[OK] Đã lưu: {out_path}")


def main():
    if not os.path.exists(METRICS_PATH):
        print(f"[ERROR] Không tìm thấy file: {METRICS_PATH}")
        print("Hãy chạy src/pipeline.py trước để tạo evaluation_metrics_final.json")
        return

    metrics = load_metrics(METRICS_PATH)

    chart_class_distribution(
        metrics, os.path.join(CHARTS_DIR, "01_class_distribution.png"))
    chart_precision_recall_f1(
        metrics, os.path.join(CHARTS_DIR, "02_precision_recall_f1.png"))
    chart_confusion_matrix(
        metrics, os.path.join(CHARTS_DIR, "03_confusion_matrix.png"))

    print("==========================================================")
    print("Đã vẽ xong 3 biểu đồ đánh giá trong docs/charts/:")
    print("  - 01_class_distribution.png")
    print("  - 02_precision_recall_f1.png")
    print("  - 03_confusion_matrix.png")
    print("==========================================================")


if __name__ == "__main__":
    main()

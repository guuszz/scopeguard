"""Build the README terminal demonstration as an animated GIF."""
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "docs" / "demo.gif"
WIDTH, HEIGHT = 1000, 560
BG, PANEL = "#070d12", "#0b141b"
GREEN, MUTED, WHITE, RED = "#4ade80", "#94a3b8", "#e2e8f0", "#fb7185"

def font(size: int, bold: bool = False):
    path = Path("C:/Windows/Fonts") / ("consolab.ttf" if bold else "consola.ttf")
    return ImageFont.truetype(str(path), size) if path.exists() else ImageFont.load_default()

TITLE, MONO, MONO_BOLD = font(22, True), font(23), font(23, True)
STEPS = [
    [("$ scopeguard validate examples/scope.yaml", GREEN)],
    [("$ scopeguard validate examples/scope.yaml", GREEN), ("VALID engagement=portfolio-lab allow=4 deny=2", WHITE)],
    [("$ scopeguard check app.example.test 10.10.20.5 --scope examples/scope.yaml", GREEN), ("ALLOW app.example.test", GREEN), ("      rule=*.example.test", MUTED), ("ALLOW 10.10.20.5", GREEN), ("      rule=10.10.0.0/16", MUTED)],
    [("$ scopeguard check admin.example.test external.test --scope examples/scope.yaml", GREEN), ("DENY  admin.example.test", RED), ("      matched deny rule: admin.example.test", MUTED), ("DENY  external.test", RED), ("      no allow rule matched", MUTED), ("exit code: 2", RED)],
    [("$ scopeguard normalize HTTPS://Example.TEST:443/a/../users/#fragment", GREEN), ("https://example.test/users/", WHITE), ("", WHITE), ("scope validated before execution ✓", GREEN)],
]

def frame(lines):
    image = Image.new("RGB", (WIDTH, HEIGHT), BG)
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((12, 12, WIDTH - 12, HEIGHT - 12), radius=22, fill=PANEL, outline="#166534", width=2)
    for x, color in ((44, "#ef4444"), (70, "#f59e0b"), (96, "#22c55e")):
        draw.ellipse((x - 8, 33, x + 8, 49), fill=color)
    draw.text((WIDTH // 2, 42), "scopeguard://demo", anchor="mm", font=TITLE, fill=MUTED)
    draw.line((34, 70, WIDTH - 34, 70), fill="#1f2937", width=2)
    y = 106
    for text, color in lines:
        draw.text((48, y), text, font=MONO_BOLD if color in {GREEN, RED} else MONO, fill=color)
        y += 52
    draw.text((48, HEIGHT - 56), "deny overrides allow  •  deterministic  •  CI ready", font=font(18), fill="#64748b")
    return image

frames = [frame(step) for step in STEPS]
OUTPUT.parent.mkdir(parents=True, exist_ok=True)
frames[0].save(OUTPUT, save_all=True, append_images=frames[1:], duration=[1000, 1500, 2300, 2500, 2500], loop=0, optimize=True)
print(f"{OUTPUT} | {OUTPUT.stat().st_size} bytes | {len(frames)} frames")


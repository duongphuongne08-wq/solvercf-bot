# SolverCF Bot (Telegram) — bản treo Render

Bot Telegram bọc đúng logic `solvercf_manual.py v3.4` (reg OTP tay, auto reg qua likemmo, login lấy key, export key). Không sửa logic gốc — chỉ thay `input()`/`print()` bằng chat Telegram.

## Các file

| File | Vai trò |
|---|---|
| `reg2_bot.py` | Toàn bộ bot (logic gốc + lớp Telegram), chỉ dùng thư viện chuẩn Python |
| `requirements.txt` | Không có phụ thuộc ngoài |
| `render.yaml` | Blueprint Render: Background Worker, plan Starter, disk 1GB tại `/var/data` |
| `.gitignore` | Không commit token / file key / config |

## 1. Tạo bot trên Telegram

Nhắn `@BotFather` → `/newbot` → lấy **token** dạng `123456:ABC...`.

## 2. Đưa code lên GitHub

```bash
git init
git add .
git commit -m "solvercf bot"
git branch -M main
git remote add origin https://github.com/<user>/<repo>.git
git push -u origin main
```

(Chỉ được commit 4 file: `reg2_bot.py`, `requirements.txt`, `render.yaml`, `.gitignore` — không đưa token lên repo.)

## 3. Deploy lên Render

1. Render → **New → Blueprint** → chọn repo vừa push (Render tự đọc `render.yaml`).
   (Hoặc **New → Background Worker** → repo → Build: `pip install -r requirements.txt`, Start: `python reg2_bot.py`, Plan: Starter.)
2. Ở bước tạo, điền biến môi trường **`BOT_TOKEN`** = token BotFather.
3. Bấm **Apply** → đợi build xong, log hiện `Bot online: @tenbot`.
4. Nhắn `/start` cho bot trên Telegram → hiện menu nút.

`DATA_DIR=/var/data` + disk 1GB: `solvercf_keys.txt`, `solvercf_keys.jsonl`, `solvercf_manual_cfg.json` được lưu bền, redeploy không mất.

## 4. Dùng bot

- `/start` — mở menu (bấm nút hoặc gõ số 1–14).
- `1` — reg 1 acc, OTP nhập tay: bot hỏi OTP trong chat, gõ OTP (hoặc `q` để huỷ).
- `2` — login acc cũ + lấy key (gửi dạng `email:password`).
- `3` / `4` — reg batch: paste danh sách email hoặc gửi file `.txt`.
- `5` — login batch: gửi file `email:pass`.
- `12` / `13` — auto reg qua likemmo (gửi dòng `email|pass|refresh_token|client_id` hoặc file).
- `6` / `7` / `8` / `14` — đổi proxy, anti-limit (delay/pause), xem config, likemmo mode.
- `9` / `10` — export ra `solvercf_keys.txt` (bot gửi luôn file về chat) / xem key.
- `/stop` — dừng job đang chạy (mỗi lúc chạy 1 job; job batch có pause/delay giữ đúng như bản gốc).

## Lưu ý vận hành

- Một lúc chỉ chạy 1 job; gửi lệnh mới khi đang chạy sẽ bị nhắc đợi hoặc `/stop`.
- Trên Render worker chạy 24/7; nếu đổi sang instance mới mà không có disk thì file key cũ sẽ mất — giữ disk như `render.yaml`.
- Muốn cấu hình bằng chat: gửi `6` (proxy `host:port:user:pass` hoặc URL, gửi `-` để bỏ), `7` nhập 6 số `min_req max_req min_acc max_acc pause_every pause_seconds`.

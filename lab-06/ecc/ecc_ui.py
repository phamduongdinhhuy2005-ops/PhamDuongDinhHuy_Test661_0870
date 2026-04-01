"""
ECC (Elliptic Curve Cryptography) – Mã hóa & Giải mã
Sử dụng đường cong secp256k1 (dạng y² = x³ + ax + b trên trường Fp).
Thuật toán: El-Gamal trên ECC (Elliptic Curve El-Gamal Encryption).
"""
import tkinter as tk
from tkinter import messagebox
import random


# ── ECC math (secp256k1-like, small demo params) ─────────────────────────────
# Để demo trên desktop không cần thư viện ngoài, dùng đường cong nhỏ.
# Tham số: y² = x³ + ax + b  (mod p)

class ECC:
    """Minimal ECC over Fp using El-Gamal encryption on a toy curve."""

    # Tham số đường cong nhỏ (demo, KHÔNG dùng trong production)
    P  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    A  = 0
    B  = 7
    Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
    Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
    N  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    G  = (Gx, Gy)

    @classmethod
    def mod_inv(cls, a, m=None):
        if m is None:
            m = cls.P
        return pow(a, m - 2, m)

    @classmethod
    def point_add(cls, P1, P2):
        if P1 is None:
            return P2
        if P2 is None:
            return P1
        x1, y1 = P1
        x2, y2 = P2
        if x1 == x2 and y1 != y2:
            return None  # point at infinity
        if P1 == P2:
            lam = (3 * x1 * x1 + cls.A) * cls.mod_inv(2 * y1) % cls.P
        else:
            lam = (y2 - y1) * cls.mod_inv(x2 - x1) % cls.P
        x3 = (lam * lam - x1 - x2) % cls.P
        y3 = (lam * (x1 - x3) - y1) % cls.P
        return (x3, y3)

    @classmethod
    def scalar_mult(cls, k, point):
        result = None
        addend = point
        while k:
            if k & 1:
                result = cls.point_add(result, addend)
            addend = cls.point_add(addend, addend)
            k >>= 1
        return result

    @classmethod
    def generate_keypair(cls):
        private_key = random.randrange(2, cls.N)
        public_key  = cls.scalar_mult(private_key, cls.G)
        return private_key, public_key

    @classmethod
    def encrypt(cls, message_int: int, public_key):
        """El-Gamal on ECC: returns (C1, C2)."""
        k = random.randrange(2, cls.N)
        C1 = cls.scalar_mult(k, cls.G)
        shared = cls.scalar_mult(k, public_key)
        # Encode: add shared.x to message (simple demo encoding)
        C2 = (message_int + shared[0]) % cls.P
        return C1, C2

    @classmethod
    def decrypt(cls, C1, C2: int, private_key: int) -> int:
        shared = cls.scalar_mult(private_key, C1)
        return (C2 - shared[0]) % cls.P

    @staticmethod
    def text_to_int(text: str) -> int:
        return int(text.encode("utf-8").hex(), 16)

    @staticmethod
    def int_to_text(n: int) -> str:
        hex_str = hex(n)[2:]
        if len(hex_str) % 2:
            hex_str = "0" + hex_str
        return bytes.fromhex(hex_str).decode("utf-8", errors="replace")


# ── GUI ───────────────────────────────────────────────────────────────────────

class ECCApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("ECC – Elliptic Curve Cryptography")
        self.root.geometry("660x620")
        self.root.resizable(False, False)
        self.root.configure(bg="#1e1e2e")

        self.private_key = None
        self.public_key  = None
        self.last_C1     = None
        self.last_C2     = None

        self._build_ui()

    # ── helpers ───────────────────────────────────────────────────────────────

    def _label(self, parent, text, **kw):
        return tk.Label(parent, text=text, bg="#1e1e2e", fg="#cdd6f4",
                        font=("Segoe UI", 10), **kw)

    def _text_box(self, parent, height=3, fg="#cdd6f4"):
        t = tk.Text(parent, height=height, width=72,
                    bg="#313244", fg=fg,
                    insertbackground="#cdd6f4",
                    font=("Consolas", 9),
                    relief="flat", padx=6, pady=4)
        return t

    def _set_text(self, widget: tk.Text, text: str):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.configure(state="disabled")

    # ── UI build ──────────────────────────────────────────────────────────────

    def _build_ui(self):
        tk.Label(self.root, text="ECC – Elliptic Curve Cryptography",
                 bg="#1e1e2e", fg="#cba6f7",
                 font=("Segoe UI", 15, "bold")).pack(pady=(16, 2))
        tk.Label(self.root, text="El-Gamal Encryption trên đường cong secp256k1",
                 bg="#1e1e2e", fg="#6c7086",
                 font=("Segoe UI", 9)).pack(pady=(0, 12))

        pad = dict(padx=26, fill="x")

        # Key section
        key_frame = tk.Frame(self.root, bg="#313244", pady=8)
        key_frame.pack(**pad, pady=(0, 10))

        self._label(key_frame, "Khóa bí mật (Private Key):").pack(anchor="w", padx=8)
        self.priv_box = self._text_box(key_frame, height=2, fg="#f9e2af")
        self.priv_box.configure(state="disabled")
        self.priv_box.pack(padx=8, pady=(2, 6))

        self._label(key_frame, "Khóa công khai (Public Key – điểm (x, y)):").pack(anchor="w", padx=8)
        self.pub_box = self._text_box(key_frame, height=2, fg="#94e2d5")
        self.pub_box.configure(state="disabled")
        self.pub_box.pack(padx=8, pady=(2, 4))

        tk.Button(key_frame, text="⚙  Tạo cặp khóa mới",
                  command=self.generate_keys,
                  bg="#cba6f7", fg="#1e1e2e",
                  font=("Segoe UI", 9, "bold"),
                  relief="flat", padx=10, pady=5,
                  cursor="hand2").pack(pady=(4, 0))

        # Input
        self._label(self.root, "Văn bản gốc (plaintext):").pack(anchor="w", **pad, pady=(0, 2))
        self.input_box = self._text_box(self.root, height=3)
        self.input_box.pack(**pad)

        # Buttons
        btn_frame = tk.Frame(self.root, bg="#1e1e2e")
        btn_frame.pack(pady=10)

        tk.Button(btn_frame, text="  🔒  Mã hóa  ", command=self.encrypt,
                  bg="#89b4fa", fg="#1e1e2e", font=("Segoe UI", 10, "bold"),
                  relief="flat", padx=10, pady=6, cursor="hand2").pack(side="left", padx=8)

        tk.Button(btn_frame, text="  🔓  Giải mã  ", command=self.decrypt,
                  bg="#a6e3a1", fg="#1e1e2e", font=("Segoe UI", 10, "bold"),
                  relief="flat", padx=10, pady=6, cursor="hand2").pack(side="left", padx=8)

        tk.Button(btn_frame, text="  ✖  Xóa  ", command=self.clear,
                  bg="#f38ba8", fg="#1e1e2e", font=("Segoe UI", 10, "bold"),
                  relief="flat", padx=10, pady=6, cursor="hand2").pack(side="left", padx=8)

        # Output
        self._label(self.root, "Kết quả:").pack(anchor="w", **pad, pady=(4, 2))
        self.output_box = self._text_box(self.root, height=4, fg="#a6e3a1")
        self.output_box.configure(state="disabled")
        self.output_box.pack(**pad)

        # Status
        self.status_var = tk.StringVar(value="Nhấn 'Tạo cặp khóa mới' để bắt đầu.")
        tk.Label(self.root, textvariable=self.status_var,
                 bg="#1e1e2e", fg="#fab387",
                 font=("Segoe UI", 9, "italic")).pack(pady=(8, 0))

    # ── actions ───────────────────────────────────────────────────────────────

    def generate_keys(self):
        self.status_var.set("Đang tạo khóa…")
        self.root.update()
        self.private_key, self.public_key = ECC.generate_keypair()
        self._set_text(self.priv_box, hex(self.private_key))
        self._set_text(self.pub_box,
                       f"x = {hex(self.public_key[0])}\ny = {hex(self.public_key[1])}")
        self.status_var.set("✔ Đã tạo cặp khóa thành công.")

    def encrypt(self):
        if self.public_key is None:
            messagebox.showwarning("Chưa có khóa", "Vui lòng tạo cặp khóa trước.")
            return
        text = self.input_box.get("1.0", "end").strip()
        if not text:
            messagebox.showwarning("Thiếu dữ liệu", "Vui lòng nhập văn bản.")
            return
        try:
            m = ECC.text_to_int(text)
            self.last_C1, self.last_C2 = ECC.encrypt(m, self.public_key)
            result = (f"C1 (điểm):\n"
                      f"  x = {hex(self.last_C1[0])}\n"
                      f"  y = {hex(self.last_C1[1])}\n"
                      f"C2 = {hex(self.last_C2)}")
            self._set_text(self.output_box, result)
            self.status_var.set("✔ Mã hóa thành công.")
        except Exception as e:
            messagebox.showerror("Lỗi mã hóa", str(e))

    def decrypt(self):
        if self.private_key is None:
            messagebox.showwarning("Chưa có khóa", "Vui lòng tạo cặp khóa trước.")
            return
        if self.last_C1 is None or self.last_C2 is None:
            messagebox.showwarning("Chưa mã hóa", "Vui lòng mã hóa văn bản trước.")
            return
        try:
            m = ECC.decrypt(self.last_C1, self.last_C2, self.private_key)
            plaintext = ECC.int_to_text(m)
            self._set_text(self.output_box, f"Văn bản gốc: {plaintext}")
            self.status_var.set("✔ Giải mã thành công.")
        except Exception as e:
            messagebox.showerror("Lỗi giải mã", str(e))

    def clear(self):
        self.input_box.delete("1.0", "end")
        self._set_text(self.output_box, "")
        self.last_C1 = self.last_C2 = None
        self.status_var.set("Đã xóa. Nhập văn bản mới để tiếp tục.")


if __name__ == "__main__":
    root = tk.Tk()
    app = ECCApp(root)
    root.mainloop()
import tkinter as tk
from tkinter import messagebox


# ── Transposition cipher logic ──────────────────────────────────────────────

def transposition_encrypt(plaintext: str, key: int):
    """Columnar transposition encryption. Returns (ciphertext, original_len)."""
    plaintext = plaintext.replace(" ", "").upper()
    original_len = len(plaintext)
    while len(plaintext) % key != 0:
        plaintext += "X"

    rows = [plaintext[i:i + key] for i in range(0, len(plaintext), key)]
    ciphertext = ""
    for col in range(key):
        for row in rows:
            ciphertext += row[col]
    return ciphertext, original_len


def transposition_decrypt(ciphertext: str, key: int, original_len=None) -> str:
    """Columnar transposition decryption. Strips padding if original_len given."""
    ciphertext = ciphertext.replace(" ", "").upper()
    total = len(ciphertext)
    num_rows = total // key
    remainder = total % key

    cols = []
    idx = 0
    for col in range(key):
        length = num_rows + (1 if col < remainder else 0)
        cols.append(list(ciphertext[idx:idx + length]))
        idx += length

    plaintext = ""
    for row in range(num_rows + (1 if remainder else 0)):
        for col in range(key):
            if row < len(cols[col]):
                plaintext += cols[col][row]

    if original_len is not None:
        return plaintext[:original_len]
    return plaintext.rstrip("X")


# ── GUI ──────────────────────────────────────────────────────────────────────

class TranspositionApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Transposition Cipher – Mã hóa & Giải mã")
        self.root.geometry("540x480")
        self.root.resizable(False, False)
        self.root.configure(bg="#1e1e2e")
        self._original_len = None
        self._build_ui()

    def _label(self, parent, text, **kw):
        return tk.Label(parent, text=text, bg="#1e1e2e", fg="#cdd6f4",
                        font=("Segoe UI", 10), **kw)

    def _build_ui(self):
        # Title
        tk.Label(self.root, text="Transposition Cipher",
                 bg="#1e1e2e", fg="#89b4fa",
                 font=("Segoe UI", 15, "bold")).pack(pady=(16, 2))
        tk.Label(self.root, text="Mã hóa và Giải mã Columnar Transposition",
                 bg="#1e1e2e", fg="#6c7086",
                 font=("Segoe UI", 9)).pack(pady=(0, 12))

        main = tk.Frame(self.root, bg="#1e1e2e")
        main.pack(fill="both", expand=True, padx=30)

        # Input
        self._label(main, "Văn bản đầu vào:").pack(anchor="w", pady=(0, 3))
        self.input_text = tk.Text(main, height=4, width=58,
                                  bg="#313244", fg="#cdd6f4",
                                  insertbackground="#cdd6f4",
                                  font=("Consolas", 10),
                                  relief="flat", padx=8, pady=6)
        self.input_text.pack(fill="x")

        # Key
        key_row = tk.Frame(main, bg="#1e1e2e")
        key_row.pack(anchor="w", pady=(10, 0))
        self._label(key_row, "Khóa (số cột):").pack(side="left")
        self.key_var = tk.StringVar(value="4")
        tk.Entry(key_row, textvariable=self.key_var, width=6,
                 bg="#313244", fg="#cdd6f4", insertbackground="#cdd6f4",
                 font=("Consolas", 11), relief="flat",
                 justify="center").pack(side="left", padx=8)

        # Buttons
        btn_frame = tk.Frame(main, bg="#1e1e2e")
        btn_frame.pack(pady=12)
        for text, cmd, color in [
            ("🔒  Mã hóa",  self.encrypt, "#89b4fa"),
            ("🔓  Giải mã", self.decrypt, "#a6e3a1"),
            ("✖  Xóa",     self.clear,   "#f38ba8"),
        ]:
            tk.Button(btn_frame, text=f"  {text}  ", command=cmd,
                      bg=color, fg="#1e1e2e",
                      font=("Segoe UI", 10, "bold"),
                      relief="flat", padx=8, pady=6,
                      cursor="hand2").pack(side="left", padx=6)

        # Output
        self._label(main, "Kết quả:").pack(anchor="w", pady=(0, 3))
        self.output_text = tk.Text(main, height=4, width=58,
                                   bg="#313244", fg="#a6e3a1",
                                   font=("Consolas", 10),
                                   relief="flat", padx=8, pady=6,
                                   state="disabled")
        self.output_text.pack(fill="x")

        # Status bar
        self.mode_var = tk.StringVar(value="")
        tk.Label(self.root, textvariable=self.mode_var,
                 bg="#1e1e2e", fg="#fab387",
                 font=("Segoe UI", 9, "italic")).pack(pady=(8, 0))

    def _get_key(self):
        try:
            k = int(self.key_var.get())
            if k < 2:
                raise ValueError
            return k
        except ValueError:
            messagebox.showerror("Lỗi khóa", "Khóa phải là số nguyên ≥ 2.")
            return None

    def _set_output(self, text):
        self.output_text.configure(state="normal")
        self.output_text.delete("1.0", "end")
        self.output_text.insert("1.0", text)
        self.output_text.configure(state="disabled")

    def encrypt(self):
        key = self._get_key()
        if key is None:
            return
        plain = self.input_text.get("1.0", "end").strip()
        if not plain:
            messagebox.showwarning("Thiếu dữ liệu", "Vui lòng nhập văn bản.")
            return
        result, self._original_len = transposition_encrypt(plain, key)
        self._set_output(result)
        self.mode_var.set(
            f"✔ Đã mã hóa với khóa = {key}  |  Độ dài gốc: {self._original_len} ký tự")

    def decrypt(self):
        key = self._get_key()
        if key is None:
            return
        cipher = self.input_text.get("1.0", "end").strip()
        if not cipher:
            messagebox.showwarning("Thiếu dữ liệu", "Vui lòng nhập văn bản.")
            return
        result = transposition_decrypt(cipher, key, self._original_len)
        self._set_output(result)
        self.mode_var.set(f"✔ Đã giải mã với khóa = {key}")

    def clear(self):
        self.input_text.delete("1.0", "end")
        self._set_output("")
        self._original_len = None
        self.mode_var.set("")


if __name__ == "__main__":
    root = tk.Tk()
    app = TranspositionApp(root)
    root.mainloop()
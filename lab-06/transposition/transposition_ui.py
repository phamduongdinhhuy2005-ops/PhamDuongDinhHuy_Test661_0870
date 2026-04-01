import tkinter as tk
from tkinter import ttk, messagebox


# ── Transposition cipher logic ──────────────────────────────────────────────

def transposition_encrypt(plaintext: str, key: int) -> str:
    """Columnar transposition encryption."""
    plaintext = plaintext.replace(" ", "").upper()
    # Pad with 'X' if needed
    while len(plaintext) % key != 0:
        plaintext += "X"

    rows = [plaintext[i:i + key] for i in range(0, len(plaintext), key)]
    ciphertext = ""
    for col in range(key):
        for row in rows:
            ciphertext += row[col]
    return ciphertext


def transposition_decrypt(ciphertext: str, key: int) -> str:
    """Columnar transposition decryption."""
    ciphertext = ciphertext.replace(" ", "").upper()
    num_rows = len(ciphertext) // key
    remainder = len(ciphertext) % key

    # Split ciphertext back into columns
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
    return plaintext


# ── GUI ──────────────────────────────────────────────────────────────────────

class TranspositionApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Transposition Cipher – Mã hóa & Giải mã")
        self.root.geometry("600x520")
        self.root.resizable(False, False)
        self.root.configure(bg="#1e1e2e")

        self._build_ui()

    def _label(self, parent, text, **kw):
        return tk.Label(parent, text=text, bg="#1e1e2e", fg="#cdd6f4",
                        font=("Segoe UI", 10), **kw)

    def _build_ui(self):
        # Title
        tk.Label(self.root, text="Transposition Cipher",
                 bg="#1e1e2e", fg="#89b4fa",
                 font=("Segoe UI", 16, "bold")).pack(pady=(18, 4))
        tk.Label(self.root, text="Mã hóa và Giải mã Columnar Transposition",
                 bg="#1e1e2e", fg="#6c7086",
                 font=("Segoe UI", 9)).pack(pady=(0, 14))

        frame = tk.Frame(self.root, bg="#1e1e2e")
        frame.pack(fill="both", padx=30)

        # Input text
        self._label(frame, "Văn bản đầu vào:").grid(row=0, column=0,
                                                      sticky="w", pady=(0, 4))
        self.input_text = tk.Text(frame, height=5, width=60,
                                  bg="#313244", fg="#cdd6f4",
                                  insertbackground="#cdd6f4",
                                  font=("Consolas", 10),
                                  relief="flat", padx=6, pady=6)
        self.input_text.grid(row=1, column=0, columnspan=2, pady=(0, 10))

        # Key
        key_row = tk.Frame(frame, bg="#1e1e2e")
        key_row.grid(row=2, column=0, columnspan=2, sticky="w", pady=(0, 14))
        self._label(key_row, "Khóa (số cột):").pack(side="left")
        self.key_var = tk.StringVar(value="4")
        tk.Entry(key_row, textvariable=self.key_var, width=8,
                 bg="#313244", fg="#cdd6f4", insertbackground="#cdd6f4",
                 font=("Consolas", 11), relief="flat").pack(side="left", padx=8)

        # Buttons
        btn_frame = tk.Frame(self.root, bg="#1e1e2e")
        btn_frame.pack(pady=4)

        tk.Button(btn_frame, text="  🔒  Mã hóa  ", command=self.encrypt,
                  bg="#89b4fa", fg="#1e1e2e", font=("Segoe UI", 10, "bold"),
                  relief="flat", padx=10, pady=6,
                  cursor="hand2").pack(side="left", padx=10)

        tk.Button(btn_frame, text="  🔓  Giải mã  ", command=self.decrypt,
                  bg="#a6e3a1", fg="#1e1e2e", font=("Segoe UI", 10, "bold"),
                  relief="flat", padx=10, pady=6,
                  cursor="hand2").pack(side="left", padx=10)

        tk.Button(btn_frame, text="  ✖  Xóa  ", command=self.clear,
                  bg="#f38ba8", fg="#1e1e2e", font=("Segoe UI", 10, "bold"),
                  relief="flat", padx=10, pady=6,
                  cursor="hand2").pack(side="left", padx=10)

        # Output
        out_frame = tk.Frame(self.root, bg="#1e1e2e")
        out_frame.pack(fill="both", padx=30, pady=(12, 0))

        self._label(out_frame, "Kết quả:").pack(anchor="w", pady=(0, 4))
        self.output_text = tk.Text(out_frame, height=5, width=60,
                                   bg="#313244", fg="#a6e3a1",
                                   font=("Consolas", 10),
                                   relief="flat", padx=6, pady=6,
                                   state="disabled")
        self.output_text.pack()

        # Mode label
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
        result = transposition_encrypt(plain, key)
        self._set_output(result)
        self.mode_var.set(f"✔ Đã mã hóa với khóa = {key}")

    def decrypt(self):
        key = self._get_key()
        if key is None:
            return
        cipher = self.input_text.get("1.0", "end").strip()
        if not cipher:
            messagebox.showwarning("Thiếu dữ liệu", "Vui lòng nhập văn bản.")
            return
        result = transposition_decrypt(cipher, key)
        self._set_output(result)
        self.mode_var.set(f"✔ Đã giải mã với khóa = {key}")

    def clear(self):
        self.input_text.delete("1.0", "end")
        self._set_output("")
        self.mode_var.set("")


if __name__ == "__main__":
    root = tk.Tk()
    app = TranspositionApp(root)
    root.mainloop()
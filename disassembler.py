import sys
import re
import hashlib
import threading
import queue
import shutil
from pathlib import Path
from typing import List, Tuple, Dict, Any, Optional
import tkinter as tk
from tkinter import filedialog, ttk, scrolledtext

try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CsError
    from keystone import Ks, KS_ARCH_X86, KS_MODE_64, KsError
except ImportError as ex_import:
    import tkinter.messagebox as mb

    error_root = tk.Tk()
    error_root.withdraw()
    mb.showerror("Dependency Error",
                 f"Missing libraries: {ex_import}\nPlease run: pip install capstone keystone-engine")
    sys.exit(1)


class BinaryAnalyzer:
    LARGE_FILE_THRESHOLD = 20 * 1024 * 1024
    PREVIEW_LIMIT = 1000

    def __init__(self, file_path: Path, save_dir: Path):
        self.file_path = file_path
        self.save_dir = save_dir
        self.exceeds_threshold = False

    @staticmethod
    def _calculate_md5(buffer: bytes) -> str:
        return hashlib.md5(buffer).hexdigest()

    @staticmethod
    def _categorize_string(s: str) -> Tuple[str, str]:
        if re.match(r'^https?://', s, re.IGNORECASE):
            return "URL", "url"
        if re.match(r'^(?:[a-zA-Z]:\\|/)[a-zA-Z0-9_.-]', s):
            return "FILE_PATH", "path"
        if re.match(r'^\d{1,3}(?:\.\d{1,3}){3}$', s):
            return "IPv4_ADDRESS", "ip"
        return "GENERAL", "general"

    def _extract_strings(self, buffer: bytes) -> List[Tuple[str, str, str]]:
        pattern = re.compile(b'[ -~]{5,}')
        found_bytes = pattern.findall(buffer)

        results = []
        for b in found_bytes:
            try:
                decoded = b.decode('ascii')
                cat, tag = self._categorize_string(decoded)
                results.append((cat, decoded, tag))
            except UnicodeDecodeError:
                continue
        return results

    def run_analysis(self) -> Dict[str, Any]:
        file_size = self.file_path.stat().st_size

        if file_size > self.LARGE_FILE_THRESHOLD:
            self.exceeds_threshold = True

        with open(self.file_path, "rb") as f:
            raw_bytes = f.read()

        md5_hash = self._calculate_md5(raw_bytes)
        strings_data = self._extract_strings(raw_bytes)

        str_file_path = self.save_dir / f"{self.file_path.name}_strings.md"
        with open(str_file_path, "w", encoding="utf-8") as sf:
            sf.write(f"# Strings Report: `{self.file_path.name}`\n\n")
            sf.write(f"- **MD5 Hash:** `{md5_hash}`\n")
            sf.write(f"- **File Size:** `{file_size} bytes`\n\n")
            sf.write("## Extracted Artifacts\n\n```text\n")
            for cat, val, _ in strings_data:
                sf.write(f"[{cat}]\t{val}\n")
            sf.write("```\n")

        asm_file_path = self.save_dir / f"{self.file_path.name}_assembly.md"
        asm_preview_data = []
        total_instructions = 0

        try:
            md = Cs(CS_ARCH_X86, CS_MODE_64)
            md.skipdata = True

            with open(asm_file_path, "w", encoding="utf-8") as af:
                af.write(f"# Disassembly Report: `{self.file_path.name}`\n\n")
                af.write(f"- **MD5 Hash:** `{md5_hash}`\n")
                af.write(f"- **File Size:** `{file_size} bytes`\n\n")
                af.write("## Architecture: x86-64\n\n```assembly\n")

                for inst in md.disasm(raw_bytes, 0x0):
                    af.write(f"0x{inst.address:08x}:\t{inst.mnemonic:<10}\t{inst.op_str}\n")

                    if total_instructions < self.PREVIEW_LIMIT:
                        asm_preview_data.append((inst.address, inst.mnemonic, inst.op_str))

                    total_instructions += 1

                af.write("```\n")
        except CsError as ex_cap:
            raise RuntimeError(f"Capstone engine failure: {ex_cap}")

        return {
            "status": "success",
            "file_name": self.file_path.name,
            "md5": md5_hash,
            "size": file_size,
            "large_file": self.exceeds_threshold,
            "strings": strings_data[:self.PREVIEW_LIMIT],
            "total_strings": len(strings_data),
            "assembly": asm_preview_data,
            "total_asm": total_instructions,
            "str_file": str_file_path,
            "asm_file": asm_file_path
        }


class ProDisassemblerGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Pro Hex Analyzer & Binary Patcher")
        self.root.geometry("1100x800")
        self.root.configure(bg="#1E1E1E")
        self.root.minsize(900, 650)

        self.target_path: Optional[Path] = None
        self.save_dir = Path(__file__).parent / "Saved_Analyses"
        self.save_dir.mkdir(parents=True, exist_ok=True)

        self.task_queue: queue.Queue = queue.Queue()
        self.is_processing = False

        self.search_targets: Dict[str, scrolledtext.ScrolledText] = {}

        self._setup_ui()
        self.root.bind("<Control-f>", self._toggle_search)
        self.root.after(100, self._poll_queue)

    def _setup_ui(self):
        style = ttk.Style()
        style.theme_use("clam")

        bg_main = "#1E1E1E"
        bg_panel = "#252526"
        text_color = "#D4D4D4"
        accent = "#007ACC"

        style.configure("TFrame", background=bg_main)
        style.configure("TLabel", background=bg_main, foreground=text_color, font=("Segoe UI", 10))
        style.configure("TButton", background=accent, foreground="white", font=("Segoe UI", 9, "bold"), borderwidth=0)
        style.map("TButton", background=[("active", "#0098FF"), ("disabled", "#555555")])
        style.configure("Header.TLabel", font=("Segoe UI", 12, "bold"), foreground="#FFFFFF")

        style.configure("TNotebook", background=bg_main, borderwidth=0)
        style.configure("TNotebook.Tab", background="#2D2D30", foreground=text_color, padding=[15, 5],
                        font=("Segoe UI", 10))
        style.map("TNotebook.Tab", background=[("selected", accent)], foreground=[("selected", "white")])

        control_frame = ttk.Frame(self.root, padding=15)
        control_frame.pack(fill="x")

        ttk.Label(control_frame, text="Target Binary:", style="Header.TLabel").pack(side="left", padx=(0, 10))

        self.path_var = tk.StringVar()
        self.path_entry = tk.Entry(control_frame, textvariable=self.path_var, bg=bg_panel, fg=text_color,
                                   insertbackground="white", font=("Consolas", 10), relief="flat", state="readonly")
        self.path_entry.pack(side="left", fill="x", expand=True, padx=5, ipady=4)

        self.btn_browse = ttk.Button(control_frame, text="BROWSE", command=self._browse_file)
        self.btn_browse.pack(side="left", padx=5, ipady=2)

        self.btn_start = ttk.Button(control_frame, text="ANALYZE", command=self._start_analysis, state="disabled")
        self.btn_start.pack(side="left", padx=5, ipady=2)

        self.progress = ttk.Progressbar(self.root, orient="horizontal", mode="indeterminate")

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=15, pady=(0, 15))

        self.tab_info = ttk.Frame(self.notebook, padding=15)
        self.notebook.add(self.tab_info, text="Dashboard")

        self.info_text = tk.Text(self.tab_info, bg=bg_panel, fg="#4EC9B0", font=("Consolas", 11), relief="flat")
        self.info_text.pack(fill="both", expand=True)
        self._update_text_widget(self.info_text,
                                 f"Initialization Complete.\nWorkspace: {self.save_dir}\nWaiting for target file...")

        self.tab_asm = ttk.Frame(self.notebook, padding=5)
        self.notebook.add(self.tab_asm, text="Assembly Preview")
        self.asm_text = scrolledtext.ScrolledText(self.tab_asm, bg=bg_panel, fg=text_color, font=("Consolas", 10),
                                                  wrap="none", relief="flat")
        self.asm_text.pack(fill="both", expand=True)
        self.search_targets[str(self.tab_asm)] = self.asm_text

        self.tab_strings = ttk.Frame(self.notebook, padding=5)
        self.notebook.add(self.tab_strings, text="Extracted Strings")
        self.str_text = scrolledtext.ScrolledText(self.tab_strings, bg=bg_panel, fg="#CE9178", font=("Consolas", 10),
                                                  wrap="none", relief="flat")
        self.str_text.pack(fill="both", expand=True)
        self.search_targets[str(self.tab_strings)] = self.str_text

        self._setup_patcher_tab()
        self._setup_search_bar()
        self._setup_syntax_tags()

        self.status_var = tk.StringVar(value="Status: Idle | Press Ctrl+F to Search")
        status_label = ttk.Label(self.root, textvariable=self.status_var, font=("Segoe UI", 9, "italic"),
                                 foreground="#4EC9B0")
        status_label.pack(fill="x", padx=15, pady=5)

    def _setup_patcher_tab(self):
        self.tab_patcher = ttk.Frame(self.notebook, padding=15)
        self.notebook.add(self.tab_patcher, text="Binary Patcher")

        ttk.Label(self.tab_patcher, text="Address / Offset (Hex):", font=("Segoe UI", 10, "bold")).grid(row=0, column=0,
                                                                                                        sticky="w",
                                                                                                        pady=(0, 5))
        self.patch_addr_var = tk.StringVar(value="0x1000")
        addr_entry = tk.Entry(self.tab_patcher, textvariable=self.patch_addr_var, bg="#252526", fg="#D4D4D4",
                              font=("Consolas", 11), relief="flat")
        addr_entry.grid(row=0, column=1, sticky="ew", padx=10, pady=(0, 5), ipady=4)

        ttk.Label(self.tab_patcher, text="New Assembly Instruction:", font=("Segoe UI", 10, "bold")).grid(row=1,
                                                                                                          column=0,
                                                                                                          sticky="w",
                                                                                                          pady=5)
        self.patch_inst_var = tk.StringVar(value="nop")
        inst_entry = tk.Entry(self.tab_patcher, textvariable=self.patch_inst_var, bg="#252526", fg="#D4D4D4",
                              font=("Consolas", 11), relief="flat")
        inst_entry.grid(row=1, column=1, sticky="ew", padx=10, pady=5, ipady=4)

        self.btn_patch = ttk.Button(self.tab_patcher, text="COMPILE & PATCH BINARY", command=self._apply_patch,
                                    state="disabled")
        self.btn_patch.grid(row=2, column=1, sticky="w", padx=10, pady=15, ipady=4)

        self.patch_log = tk.Text(self.tab_patcher, bg="#252526", fg="#6A9955", font=("Consolas", 10), relief="flat",
                                 height=10)
        self.patch_log.grid(row=3, column=0, columnspan=2, sticky="nsew", pady=10)
        self.patch_log.config(state="disabled")

        self.tab_patcher.columnconfigure(1, weight=1)
        self.tab_patcher.rowconfigure(3, weight=1)

    def _setup_search_bar(self):
        self.search_frame = ttk.Frame(self.root, padding=5)

        ttk.Label(self.search_frame, text="Search:").pack(side="left", padx=5)
        self.search_var = tk.StringVar()
        self.search_entry = tk.Entry(self.search_frame, textvariable=self.search_var, bg="#252526", fg="#D4D4D4",
                                     font=("Consolas", 10), relief="flat")
        self.search_entry.pack(side="left", fill="x", expand=True, padx=5, ipady=3)
        self.search_entry.bind("<Return>", lambda e: self._execute_search())

        ttk.Button(self.search_frame, text="FIND", command=self._execute_search).pack(side="left", padx=5)
        ttk.Button(self.search_frame, text="CLEAR", command=self._clear_search).pack(side="left", padx=5)

    def _toggle_search(self, event=None):
        if self.search_frame.winfo_ismapped():
            self.search_frame.pack_forget()
            self._clear_search()
        else:
            self.search_frame.pack(fill="x", padx=15, pady=(0, 5), before=self.status_var.master.winfo_children()[-1])
            self.search_entry.focus()

    def _execute_search(self):
        query = self.search_var.get()
        current_tab_id = self.notebook.select()
        target_widget = self.search_targets.get(current_tab_id)

        if not target_widget or not query:
            return

        target_widget.tag_remove("search_highlight", "1.0", "end")

        pos = "1.0"
        first_match = None
        match_count = 0

        while True:
            pos = target_widget.search(query, pos, stopindex="end", nocase=True)
            if not pos:
                break
            if not first_match:
                first_match = pos

            end_pos = f"{pos}+{len(query)}c"
            target_widget.tag_add("search_highlight", pos, end_pos)
            pos = end_pos
            match_count += 1

        if first_match:
            target_widget.see(first_match)
            self.status_var.set(f"Search: Found {match_count} matches.")
        else:
            self.status_var.set("Search: No matches found.")

    def _clear_search(self):
        self.search_var.set("")
        for widget in self.search_targets.values():
            widget.tag_remove("search_highlight", "1.0", "end")
        self.status_var.set("Search cleared.")

    def _setup_syntax_tags(self):
        for widget in self.search_targets.values():
            widget.tag_config("search_highlight", background="#007ACC", foreground="white")

        self.asm_text.tag_config("address", foreground="#569CD6")
        self.asm_text.tag_config("mnemonic", foreground="#C586C0")
        self.asm_text.tag_config("operand", foreground="#CE9178")

        self.str_text.tag_config("url", foreground="#569CD6", underline=True)
        self.str_text.tag_config("path", foreground="#C586C0")
        self.str_text.tag_config("ip", foreground="#4EC9B0", font=("Consolas", 10, "bold"))
        self.str_text.tag_config("general", foreground="#CE9178")
        self.str_text.tag_config("info", foreground="#6A9955")

    @staticmethod
    def _update_text_widget(widget: tk.Text, content: str, append: bool = False):
        widget.config(state="normal")
        if not append:
            widget.delete("1.0", "end")
        widget.insert("end", content)
        widget.see("end")
        widget.config(state="disabled")

    def _browse_file(self):
        filetypes = [("Executables & Binaries", "*.exe;*.dll;*.sys;*.elf;*.bin"), ("All Files", "*.*")]
        selected = filedialog.askopenfilename(title="Select File to Analyze", filetypes=filetypes)

        if selected:
            self.target_path = Path(selected)
            self.path_var.set(str(self.target_path))
            self.btn_start.config(state="normal")
            self.btn_patch.config(state="normal")

            size_kb = self.target_path.stat().st_size / 1024
            self.status_var.set(f"Target selected: {self.target_path.name} ({size_kb:.2f} KB)")
            self._update_text_widget(self.info_text, f"Target Validated: {self.target_path}\nReady to analyze.")
            self._update_text_widget(self.patch_log, f"Target loaded for patching: {self.target_path.name}\n")

    def _start_analysis(self):
        if not self.target_path or self.is_processing:
            return

        self.is_processing = True
        self.btn_start.config(state="disabled")
        self.btn_browse.config(state="disabled")

        self.progress.pack(fill="x", padx=15, pady=(0, 10), before=self.notebook)
        self.progress.start(15)
        self.status_var.set("Engine running... Performing static analysis.")
        self.notebook.select(self.tab_info)

        self._update_text_widget(self.asm_text, "")
        self._update_text_widget(self.str_text, "")

        self._update_text_widget(self.info_text,
                                 "Executing Analysis Pipeline:\n- Generating MD5 Hash\n- Extracting ASCII Data\n- Running Capstone Disassembler\n\nPlease wait...")

        threading.Thread(target=self._worker_thread, daemon=True).start()

    def _apply_patch(self):
        if not self.target_path:
            return

        addr_str = self.patch_addr_var.get().strip()
        asm_code = self.patch_inst_var.get().strip()

        try:
            offset = int(addr_str, 16)

            ks = Ks(KS_ARCH_X86, KS_MODE_64)
            encoding, count = ks.asm(asm_code)

            if not encoding:
                raise RuntimeError("Keystone failed to encode instruction.")

            patch_bytes = bytes(encoding)
            hex_representation = " ".join([f"{b:02x}" for b in patch_bytes])

            patched_filename = f"{self.target_path.stem}_patched{self.target_path.suffix}"
            out_path = self.save_dir / patched_filename

            shutil.copy2(self.target_path, out_path)

            with open(out_path, "r+b") as f:
                f.seek(offset)
                f.write(patch_bytes)

            log_msg = (f"\n[SUCCESS] Patch Applied Successfully!\n"
                       f"-> Target Offset : {hex(offset)}\n"
                       f"-> Instruction   : {asm_code}\n"
                       f"-> Compiled Hex  : {hex_representation}\n"
                       f"-> Saved To      : {out_path}\n")
            self._update_text_widget(self.patch_log, log_msg, append=True)
            self.status_var.set(f"Binary patched and saved as {patched_filename}")

        except ValueError:
            self._update_text_widget(self.patch_log, "\n[ERROR] Invalid address format. Use Hex (e.g., 0x1000)\n",
                                     append=True)
        except KsError as ex_ks:
            self._update_text_widget(self.patch_log, f"\n[ERROR] Assembly compilation failed: {ex_ks}\n", append=True)
        except Exception as ex_gen:
            self._update_text_widget(self.patch_log, f"\n[ERROR] Patch operation failed: {ex_gen}\n", append=True)

    def _worker_thread(self):
        try:
            if self.target_path:
                analyzer = BinaryAnalyzer(self.target_path, self.save_dir)
                result = analyzer.run_analysis()
                self.task_queue.put(result)
        except Exception as ex_thread:
            self.task_queue.put({"status": "error", "message": str(ex_thread)})

    def _poll_queue(self):
        try:
            payload = self.task_queue.get_nowait()
            self._handle_analysis_completion(payload)
        except queue.Empty:
            self.root.after(100, self._poll_queue)

    def _handle_analysis_completion(self, payload: dict):
        self.progress.stop()
        self.progress.pack_forget()

        if payload.get("status") == "error":
            self._update_text_widget(self.info_text, f"CRITICAL PIPELINE FAILURE:\n{payload.get('message')}")
            self.status_var.set("Analysis aborted due to an error.")
        else:
            self._render_success_data(payload)
            self.status_var.set("Analysis completed successfully. Workspace secured.")

        self.is_processing = False
        self.btn_start.config(state="normal")
        self.btn_browse.config(state="normal")

    def _render_success_data(self, data: dict):
        trunc_warn = "\n[!] WARNING: Target exceeds 20MB. Translation was fully completed and saved to .md files, but UI preview is limited for stability." if \
        data['large_file'] else ""

        dashboard_info = (
            f"--- ANALYSIS REPORT ---\n\n"
            f"Target : {data['file_name']}\n"
            f"Size   : {data['size']} bytes\n"
            f"MD5    : {data['md5']}\n"
            f"{trunc_warn}\n\n"
            f"Disassembled Instructions : {data['total_asm']}\n"
            f"Strings Extracted         : {data['total_strings']}\n\n"
            f"Output Artifacts (Markdown):\n"
            f"-> {data['asm_file']}\n"
            f"-> {data['str_file']}"
        )
        self._update_text_widget(self.info_text, dashboard_info)

        self.str_text.config(state="normal")
        self.str_text.insert("end", f"; Displaying UI preview. Full dataset saved to markdown artifacts.\n\n", "info")
        for cat, val, tag in data["strings"]:
            self.str_text.insert("end", f"[{cat}]\t", "info")
            self.str_text.insert("end", f"{val}\n", tag)
        self.str_text.config(state="disabled")

        self.asm_text.config(state="normal")
        self.asm_text.insert("end", f"; Displaying UI preview. Full dataset saved to markdown artifacts.\n\n", "info")
        for addr, mnemonic, op_str in data["assembly"]:
            self.asm_text.insert("end", f"0x{addr:08x}:  ", "address")
            self.asm_text.insert("end", f"{mnemonic:<10} ", "mnemonic")
            self.asm_text.insert("end", f"{op_str}\n", "operand")
        self.asm_text.config(state="disabled")


if __name__ == "__main__":
    app_root = tk.Tk()
    app = ProDisassemblerGUI(app_root)
    app_root.mainloop()
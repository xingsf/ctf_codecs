# -*- coding: utf-8 -*-
"""
CTF 解题大全工具  (Python + tkinter)
参考「随波逐流 CTF编码工具」界面，实现分类导航、搜索、单功能编解码、
一键智能解码、密钥输入、哈希计算等功能。

运行:  python3 main.py
"""
import sys
import tkinter as tk
from tkinter import ttk, font, messagebox

import ctf_codecs as C

# ---------------------------------------------------------------- 主题配色 ---
BG = "#1e1e1e"          # 主背景
PANEL = "#252526"       # 面板背景
PANEL2 = "#2d2d30"      # 次级面板
EDITOR = "#1e1e1e"      # 编辑区
FG = "#d4d4d4"          # 主文字
FG_DIM = "#858585"      # 暗文字
ACCENT = "#007acc"      # 强调蓝
ACCENT2 = "#0e639c"     # 按钮蓝
GREEN = "#4ec9b0"       # 结果高亮
YELLOW = "#dcdcaa"      # 分类高亮
BORDER = "#3e3e42"
SELECT = "#094771"


class App:
    def __init__(self, root):
        self.root = root
        self.root.title("CTF解题大全工具  Python版  v1.0")
        self.root.geometry("1180x760")
        self.root.configure(bg=BG)

        self.current_key = ""
        self._build_style()
        self._build_menu()
        self._build_main()
        self._init_tree()

    # ------------------------------------------------------------ 样式 ---
    def _build_style(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure("Treeview",
                        background=PANEL, fieldbackground=PANEL,
                        foreground=FG, borderwidth=0, rowheight=22)
        style.configure("Treeview.Heading",
                        background=PANEL2, foreground=FG, relief="flat")
        style.map("Treeview", background=[("selected", SELECT)])
        style.configure("TEntry", fieldbackground=EDITOR, foreground=FG,
                        insertcolor=FG, bordercolor=BORDER)
        style.configure("Horizontal.TScrollbar", background=PANEL2,
                        troughcolor=PANEL, bordercolor=BORDER)

    # ------------------------------------------------------------ 菜单 ---
    def _build_menu(self):
        menubar = tk.Menu(self.root, bg=PANEL2, fg=FG,
                          activebackground=ACCENT, activeforeground="white",
                          tearoff=0)
        categories = C.get_categories()
        # 每个分类一个菜单，列出该分类下的功能
        for cat in categories:
            m = tk.Menu(menubar, bg=PANEL2, fg=FG,
                        activebackground=ACCENT, activeforeground="white",
                        tearoff=0)
            for item in C.REGISTRY:
                if item["category"] == cat:
                    m.add_command(label=item["name"],
                                  command=lambda f=item: self._apply_single(f))
            menubar.add_cascade(label=cat, menu=m)
        # 帮助菜单
        helpm = tk.Menu(menubar, bg=PANEL2, fg=FG,
                        activebackground=ACCENT, activeforeground="white", tearoff=0)
        helpm.add_command(label="使用说明", command=self._show_help)
        helpm.add_command(label="关于", command=self._show_about)
        menubar.add_cascade(label="帮助", menu=helpm)
        self.root.config(menu=menubar)

    # ------------------------------------------------------------ 主布局 ---
    def _build_main(self):
        # 顶部工具条
        toolbar = tk.Frame(self.root, bg=PANEL, height=30)
        toolbar.pack(fill="x", side="top")
        tk.Label(toolbar, text="密文 key/str/utf:", bg=PANEL, fg=FG_DIM,
                 font=("微软雅黑", 9)).pack(side="left", padx=(10, 4))
        self.key_var = tk.StringVar()
        self.key_entry = tk.Entry(toolbar, textvariable=self.key_var,
                                  bg=EDITOR, fg=FG, insertbackground=FG,
                                  relief="flat", width=30,
                                  font=("Consolas", 10))
        self.key_entry.pack(side="left", ipady=3)
        self.key_entry.bind("<KeyRelease>", self._on_key_change)
        tk.Label(toolbar, text="(可选，带key功能需要)", bg=PANEL,
                 fg=FG_DIM, font=("微软雅黑", 8)).pack(side="left", padx=4)

        # 主体：左侧导航 + 右侧工作区
        body = tk.Frame(self.root, bg=BG)
        body.pack(fill="both", expand=True)

        # ---------------- 左侧导航栏 ----------------
        left = tk.Frame(body, bg=PANEL, width=230)
        left.pack(fill="y", side="left")
        left.pack_propagate(False)

        self.search_var = tk.StringVar()
        se = tk.Entry(left, textvariable=self.search_var, bg=EDITOR, fg=FG,
                      insertbackground=FG, relief="flat",
                      font=("微软雅黑", 10))
        se.pack(fill="x", padx=8, pady=(8, 4), ipady=4)
        self.search_var.trace_add("write", lambda *_: self._filter_tree())
        tk.Label(left, text="🔍 搜索功能...", bg=PANEL, fg=FG_DIM,
                 font=("微软雅黑", 8)).pack(anchor="w", padx=10)

        # 收藏夹
        self.fav_cat = "★ 收藏"
        self.tree = ttk.Treeview(left, show="tree", selectmode="browse")
        self.tree.pack(fill="both", expand=True, padx=4, pady=6)
        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)
        self.tree.bind("<Button-3>", self._on_right_click)

        # ---------------- 右侧工作区 ----------------
        right = tk.Frame(body, bg=BG)
        right.pack(fill="both", expand=True, side="left")

        # 输入区标题栏
        in_head = tk.Frame(right, bg=PANEL2, height=26)
        in_head.pack(fill="x")
        self.input_len_var = tk.StringVar(value="输入: 0")
        tk.Label(in_head, text="● 输入区 · 待解码", bg=PANEL2, fg=FG,
                 font=("微软雅黑", 9, "bold")).pack(side="left", padx=10)
        tk.Label(in_head, textvariable=self.input_len_var, bg=PANEL2,
                 fg=FG_DIM, font=("微软雅黑", 8)).pack(side="left", padx=6)
        # 一键解码按钮
        self.decode_btn = tk.Button(in_head, text="⚡ 一键解码",
                                    bg=ACCENT2, fg="white", relief="flat",
                                    font=("微软雅黑", 10, "bold"),
                                    activebackground=ACCENT, cursor="hand2",
                                    command=self._one_click_decode)
        self.decode_btn.pack(side="right", padx=8, pady=3, ipadx=10)

        # 输入文本区
        self.input_text = tk.Text(right, bg=EDITOR, fg=FG,
                                  insertbackground=FG, relief="flat",
                                  font=("Consolas", 11), wrap="none",
                                  undo=True, height=10)
        self.input_text.pack(fill="both", expand=True, padx=8, pady=(4, 2))
        self.input_text.bind("<KeyRelease>", self._on_input_change)
        # 右键菜单：编辑密文
        self.in_menu = tk.Menu(self.input_text, tearoff=0, bg=PANEL2, fg=FG,
                               activebackground=ACCENT)
        self.in_menu.add_command(label="全选", command=lambda: self.input_text.tag_add("sel", "1.0", "end"))
        self.in_menu.add_command(label="清空", command=lambda: self.input_text.delete("1.0", "end"))
        self.in_menu.add_command(label="编辑密文(转为可编辑输入)", command=self._edit_cipher)
        self.input_text.bind("<Button-3>", lambda e: self.in_menu.post(e.x_root, e.y_root))

        # 输出区标题栏
        out_head = tk.Frame(right, bg=PANEL2, height=26)
        out_head.pack(fill="x")
        tk.Label(out_head, text="● 输出区 · 解码结果", bg=PANEL2, fg=FG,
                 font=("微软雅黑", 9, "bold")).pack(side="left", padx=10)
        self.output_len_var = tk.StringVar(value="输出: 0")
        tk.Label(out_head, textvariable=self.output_len_var, bg=PANEL2,
                 fg=FG_DIM, font=("微软雅黑", 8)).pack(side="left", padx=6)
        tk.Button(out_head, text="清空", bg=PANEL2, fg=FG_DIM, relief="flat",
                  font=("微软雅黑", 8), command=self._clear_output).pack(side="right", padx=8)

        # 输出文本区(带标签着色)
        out_frame = tk.Frame(right, bg=EDITOR)
        out_frame.pack(fill="both", expand=True, padx=8, pady=(2, 8))
        self.output_text = tk.Text(out_frame, bg=EDITOR, fg=GREEN,
                                   insertbackground=FG, relief="flat",
                                   font=("Consolas", 10), wrap="word")
        self.output_text.pack(side="left", fill="both", expand=True)
        scroll = ttk.Scrollbar(out_frame, command=self.output_text.yview)
        scroll.pack(side="right", fill="y")
        self.output_text.config(yscrollcommand=scroll.set)
        # 标签样式
        self.output_text.tag_config("cat", foreground=YELLOW, font=("Consolas", 10, "bold"))
        self.output_text.tag_config("name", foreground="#569cd6", font=("Consolas", 10))
        self.output_text.tag_config("res", foreground=GREEN)
        self.output_text.tag_config("low", foreground=FG_DIM)
        self.output_text.tag_config("flag", foreground="#ffd700", font=("Consolas", 11, "bold"))

        # 底部状态栏
        status = tk.Frame(self.root, bg=PANEL2, height=22)
        status.pack(fill="x", side="bottom")
        tk.Label(status, text="密文已裁剪，旗到擒来 · 仅供测试学习，禁止非法商用，使用责任自负",
                 bg=PANEL2, fg=FG_DIM, font=("微软雅黑", 8)).pack(side="left", padx=10)

    # ------------------------------------------------------------ 树初始化 ---
    def _init_tree(self):
        self.tree.delete(*self.tree.get_children())
        # 收藏夹节点
        self.fav_node = self.tree.insert("", "end", text=self.fav_cat, open=False,
                                         tags=("catnode",))
        self.cat_nodes = {}
        for cat in C.get_categories():
            node = self.tree.insert("", "end", text="%s (%d)" % (
                cat, sum(1 for i in C.REGISTRY if i["category"] == cat)),
                tags=("catnode",))
            self.cat_nodes[cat] = node
            for idx, item in enumerate(C.REGISTRY):
                if item["category"] == cat:
                    self.tree.insert(node, "end", text=item["name"],
                                     tags=("func", "cat_%s" % cat, "idx_%d" % idx))
        self.tree.tag_configure("catnode", foreground=YELLOW)
        self.tree.tag_configure("func", foreground=FG)
        # 收藏项映射
        self.favorites = set()

    def _filter_tree(self):
        kw = self.search_var.get().strip().lower()
        for cat, node in self.cat_nodes.items():
            children = self.tree.get_children(node)
            visible = 0
            for ch in children:
                text = self.tree.item(ch, "text").lower()
                if not kw or kw in text or kw in cat.lower():
                    self.tree.item(ch, text=self.tree.item(ch, "text"))  # 保持
                    self.tree.reattach(ch, node, "end")
                    visible += 1
                else:
                    self.tree.detach(ch)
            if kw:
                self.tree.item(node, text="%s (匹配%d)" % (cat, visible))
            else:
                self.tree.item(node, text="%s (%d)" % (
                    cat, sum(1 for i in C.REGISTRY if i["category"] == cat)))

    # ------------------------------------------------------------ 事件 ---
    def _on_key_change(self, event=None):
        self.current_key = self.key_var.get()

    def _on_input_change(self, event=None):
        txt = self.input_text.get("1.0", "end-1c")
        self.input_len_var.set("输入: %d" % len(txt))

    def _get_input(self):
        return self.input_text.get("1.0", "end-1c")

    def _on_tree_select(self, event=None):
        sel = self.tree.selection()
        if not sel:
            return
        item = self.tree.item(sel[0])
        tags = item.get("tags", [])
        for tag in tags:
            if tag.startswith("idx_"):
                idx = int(tag.split("_")[1])
                self._apply_single(C.REGISTRY[idx])
                break

    def _on_right_click(self, event):
        # 右键收藏/取消收藏
        row = self.tree.identify_row(event.y)
        if not row:
            return
        self.tree.selection_set(row)
        text = self.tree.item(row, "text")
        menu = tk.Menu(self.root, tearoff=0, bg=PANEL2, fg=FG,
                       activebackground=ACCENT)
        menu.add_command(label="收藏/取消收藏", command=lambda: self._toggle_fav(row, text))
        menu.post(event.x_root, event.y_root)

    def _toggle_fav(self, row, text):
        if row in self.favorites:
            self.favorites.discard(row)
        else:
            self.favorites.add(row)
        prefix = "★ " if row in self.favorites else ""
        self.tree.item(row, text=prefix + text.lstrip("★ "))

    def _edit_cipher(self):
        messagebox.showinfo("编辑密文", "请直接在上方输入区修改密文，工具会实时响应。")

    def _clear_output(self):
        self.output_text.delete("1.0", "end")
        self.output_len_var.set("输出: 0")

    # ------------------------------------------------------------ 核心动作 ---
    def _apply_single(self, func_item):
        """对输入应用单个功能，结果显示在输出区。"""
        text = self._get_input()
        if not text:
            messagebox.showwarning("提示", "请先在输入区填写内容。")
            return
        key = self.key_var.get()
        try:
            result = func_item["func"](text, key)
        except Exception as e:
            result = "执行出错: %s" % e
        self.output_text.delete("1.0", "end")
        self.output_text.insert("end", "[%s] %s\n" % (func_item["category"], ""), "cat")
        self.output_text.insert("end", "  %s:\n" % func_item["name"], "name")
        self.output_text.insert("end", result + "\n", "flag" if "flag{" in result.lower() else "res")
        self.output_len_var.set("输出: %d 字符" % len(result))

    def _one_click_decode(self):
        """一键遍历所有解码功能，按可读性排序展示结果。"""
        text = self._get_input()
        if not text:
            messagebox.showwarning("提示", "请先在输入区填写内容。")
            return
        self.decode_btn.config(text="解码中...", state="disabled")
        self.root.update_idletasks()
        key = self.key_var.get()
        results = C.decode_all(text, key, kinds=("decode", "hash", "util"))
        self.output_text.delete("1.0", "end")
        self.output_text.insert("end", "共尝试 %d 项功能，%d 项产生结果\n\n" % (
            len(C.REGISTRY), len(results)), "cat")

        last_cat = None
        shown = 0
        for score, cat, name, res in results:
            if shown >= 60:
                break
            if cat != last_cat:
                self.output_text.insert("end", "\n── [%s] ──\n" % cat, "cat")
                last_cat = cat
            self.output_text.insert("end", "[%s] " % name, "name")
            # flag 高亮
            disp = res if len(res) < 500 else res[:500] + "…"
            tag = "flag" if "flag{" in res.lower() else ("res" if score > 0.85 else "low")
            self.output_text.insert("end", disp + "\n", tag)
            shown += 1
        if not results:
            self.output_text.insert("end", "没有产生任何解码结果，请确认输入内容。\n", "low")
        self.output_len_var.set("输出: %d 项结果" % shown)
        self.decode_btn.config(text="⚡ 一键解码", state="normal")

    # ------------------------------------------------------------ 帮助 ---
    def _show_help(self):
        messagebox.showinfo("使用说明",
            "1. 在输入区粘贴密文\n"
            "2. 点击「⚡ 一键解码」自动尝试所有解码方式，按可读性排序\n"
            "3. 或在左侧分类树中点击具体功能单独调用\n"
            "4. 带 key 的功能(如维吉尼亚、XOR、凯撒指定位移)请在顶部密钥框输入 key\n"
            "5. 哈希类(MD5/SHA 等)直接用输入内容计算\n"
            "6. 右键左侧功能项可收藏\n\n"
            "提示：flag 结果会用金色高亮显示。")

    def _show_about(self):
        messagebox.showinfo("关于", "CTF解题大全工具 Python版 v1.0\n"
            "基于 tkinter 实现，内置 %d 项编解码功能。\n"
            "仅供 CTF 学习与测试使用。" % len(C.REGISTRY))


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()

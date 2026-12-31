"""PCAP CTF Generator | Maloy Roy Orko | Web Security Insights."""
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from generator import CATALOG, DIFFICULTIES, generate

VERSION="1.2.0"

def asset(name):
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent)) / name

def unique_folder(parent):
    return Path(tempfile.mkdtemp(prefix="WSI-Challenge-",dir=parent))

def enable_high_dpi():
    if sys.platform != "win32":
        return
    import ctypes
    try:
        user32=ctypes.windll.user32
        fn=user32.SetProcessDpiAwarenessContext
        fn.argtypes=[ctypes.c_void_p]
        fn.restype=ctypes.c_int
        if fn(ctypes.c_void_p(-4)):
            return
    except (AttributeError,OSError):
        pass
    try:
        if ctypes.windll.shcore.SetProcessDpiAwareness(1)==0:
            return
    except (AttributeError,OSError):
        pass
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except (AttributeError,OSError):
        pass

def configure_scaling(root):
    if sys.platform=="win32":
        import ctypes
        try:
            fn=ctypes.windll.user32.GetDpiForWindow
            fn.argtypes=[ctypes.c_void_p];fn.restype=ctypes.c_uint
            dpi=fn(root.winfo_id())
            if 72<=dpi<=480:root.tk.call("tk","scaling",dpi/72)
        except (AttributeError,OSError):
            pass
    return max(0.75,min(3.0,float(root.tk.call("tk","scaling"))/(96/72)))

def category(name):return name.split(" ",1)[0]

class Application:
    def __init__(self,root):
        self.root=root
        self.scale=configure_scaling(root)
        px=lambda n:max(1,round(n*self.scale))
        self.px=px
        root.title("WSI | PCAP CTF Generator")
        screen_w,screen_h=root.winfo_screenwidth(),root.winfo_screenheight()
        root.geometry(f"{min(px(1120),max(640,screen_w-40))}x{min(px(790),max(500,screen_h-100))}")
        root.minsize(min(px(880),max(640,screen_w-40)),min(px(610),max(480,screen_h-100)))
        root.configure(bg="#f3f3f3")
        try:root.iconbitmap(str(asset("wsi.ico")))
        except tk.TclError:pass
        style=ttk.Style(root);style.theme_use("clam")
        font=("Segoe UI",11) if sys.platform=="win32" else ("TkDefaultFont",11)
        self.font=font
        style.configure(".",font=font,background="#f3f3f3",foreground="#171717")
        style.configure("TFrame",background="#f3f3f3")
        style.configure("Panel.TFrame",background="#ffffff")
        style.configure("Panel.TLabel",background="#ffffff",foreground="#171717")
        style.configure("Muted.TLabel",background="#ffffff",foreground="#454545")
        style.configure("TEntry",padding=px(8),fieldbackground="#ffffff",foreground="#151515",bordercolor="#858585",lightcolor="#ffffff",darkcolor="#ffffff",insertcolor="#151515")
        style.configure("TCombobox",padding=px(7),fieldbackground="#ffffff",foreground="#151515",bordercolor="#858585",arrowcolor="#171717")
        style.map("TCombobox",fieldbackground=[("readonly","#ffffff")],foreground=[("readonly","#151515")],selectbackground=[("readonly","#ffffff")],selectforeground=[("readonly","#151515")])
        style.configure("TButton",padding=(px(10),px(7)),background="#e9e9e9",foreground="#171717",bordercolor="#858585")
        style.map("TButton",background=[("active","#d8d8d8")])
        style.configure("Primary.TButton",background="#171717",foreground="#ffffff",padding=(px(16),px(11)),font=(font[0],12,"bold"),bordercolor="#171717")
        style.map("Primary.TButton",background=[("active","#393939"),("disabled","#777777")],foreground=[("disabled","#ffffff")])
        style.configure("TCheckbutton",background="#ffffff",foreground="#171717",padding=px(3))
        style.configure("Vertical.TScrollbar",arrowsize=px(15),background="#d1d1d1",troughcolor="#f3f3f3",bordercolor="#cccccc")
        root.option_add("*TCombobox*Listbox.font",font)
        self.query=tk.StringVar();self.category=tk.StringVar(value="All protocols")
        self.variant=tk.StringVar(value=next(iter(CATALOG)))
        self.difficulty=tk.StringVar(value="Medium");self.fmt=tk.StringVar(value="pcapng")
        self.flag=tk.StringVar(value="");self.decoy=tk.StringVar(value="");self.seed=tk.StringVar(value=str(secrets.randbelow(2**63)))
        self.noise=tk.StringVar(value="0");self.count=tk.StringVar(value="1")
        self.destination=tk.StringVar(value=str(Path.home()/"Documents"))
        if not Path(self.destination.get()).is_dir():self.destination.set(str(Path.home()))
        self.key=tk.BooleanVar(value=True);self.status=tk.StringVar(value="Ready · Offline")
        self.last_output=None

        header=tk.Frame(root,bg="#171717",padx=px(24),pady=px(16));header.pack(fill="x")
        tk.Label(header,text="WSI",bg="#ffffff",fg="#171717",font=(font[0],21,"bold"),padx=px(10),pady=px(5)).pack(side="left",padx=(0,px(16)))
        title=tk.Frame(header,bg="#171717");title.pack(side="left",fill="x",expand=True)
        tk.Label(title,text="PCAP CTF Generator",font=(font[0],22,"bold"),bg="#171717",fg="#ffffff").pack(anchor="w")
        tk.Label(title,text="Maloy Roy Orko | Web Security Insights",font=(font[0],10),bg="#171717",fg="#e4e4e4").pack(anchor="w")
        tk.Label(header,text="v"+VERSION,bg="#171717",fg="#ffffff",font=(font[0],11,"bold")).pack(side="right",padx=(px(8),0))

        footer=tk.Frame(root,bg="#ffffff",padx=px(20),pady=px(10));footer.pack(side="bottom",fill="x")
        self.open_button=ttk.Button(footer,text="Open output folder",command=self.open_output,state="disabled")
        self.open_button.pack(side="right")
        tk.Label(footer,textvariable=self.status,anchor="w",bg="#ffffff",fg="#171717",font=(font[0],10,"bold")).pack(side="left",fill="x",expand=True)
        body=ttk.Frame(root,padding=px(14));body.pack(fill="both",expand=True)
        body.columnconfigure(0,weight=2,uniform="panels");body.columnconfigure(1,weight=3,uniform="panels");body.rowconfigure(0,weight=1)
        left=ttk.Frame(body,style="Panel.TFrame",padding=px(14));left.grid(row=0,column=0,sticky="nsew",padx=(0,px(10)))
        right=ttk.Frame(body,style="Panel.TFrame");right.grid(row=0,column=1,sticky="nsew")
        ttk.Label(left,text="Challenge catalogue",style="Panel.TLabel",font=(font[0],16,"bold")).pack(anchor="w")
        ttk.Label(left,text="Protocol",style="Panel.TLabel").pack(anchor="w",pady=(px(12),px(4)))
        categories=["All protocols"]+sorted({category(x) for x in CATALOG})
        ttk.Combobox(left,textvariable=self.category,values=categories,state="readonly").pack(fill="x")
        ttk.Label(left,text="Search variants",style="Panel.TLabel").pack(anchor="w",pady=(px(10),px(4)))
        ttk.Entry(left,textvariable=self.query).pack(fill="x",pady=(0,px(8)))
        self.result_count=ttk.Label(left,style="Muted.TLabel");self.result_count.pack(anchor="w",pady=(0,px(6)))
        listframe=ttk.Frame(left,style="Panel.TFrame");listframe.pack(fill="both",expand=True)
        self.listbox=tk.Listbox(listframe,activestyle="none",exportselection=False,bg="#ffffff",fg="#151515",selectbackground="#171717",selectforeground="#ffffff",font=(font[0],12),highlightthickness=px(1),highlightbackground="#999999",highlightcolor="#171717",relief="flat")
        scroll=ttk.Scrollbar(listframe,command=self.listbox.yview);self.listbox.configure(yscrollcommand=scroll.set)
        self.listbox.pack(side="left",fill="both",expand=True);scroll.pack(side="right",fill="y")
        self.listbox.bind("<<ListboxSelect>>",self.on_select)
        self.query.trace_add("write",lambda *_:self.filter());self.category.trace_add("write",lambda *_:self.filter())
        self.hint=ttk.Label(left,style="Muted.TLabel",wraplength=px(300),justify="left");self.hint.pack(fill="x",pady=(px(10),0))
        left.bind("<Configure>",lambda event:self.hint.configure(wraplength=max(px(120),event.width-px(30))))
        self.filter()

        top=ttk.Frame(right,style="Panel.TFrame",padding=(px(16),px(14),px(16),px(8)));top.pack(fill="x")
        ttk.Label(top,text="Challenge settings",style="Panel.TLabel",font=(font[0],16,"bold")).pack(anchor="w")
        self.selected_title=ttk.Label(top,textvariable=self.variant,style="Muted.TLabel",wraplength=px(480));self.selected_title.pack(anchor="w",pady=(px(4),0))
        canvas=tk.Canvas(right,bg="#ffffff",highlightthickness=0,borderwidth=0)
        scrollbar=ttk.Scrollbar(right,command=canvas.yview);canvas.configure(yscrollcommand=scrollbar.set)
        scrollframe=ttk.Frame(right,style="Panel.TFrame");scrollframe.pack(fill="both",expand=True)
        canvas.pack(in_=scrollframe,side="left",fill="both",expand=True);scrollbar.pack(in_=scrollframe,side="right",fill="y")
        form=ttk.Frame(canvas,style="Panel.TFrame",padding=(px(16),px(4),px(16),px(10)))
        window=canvas.create_window((0,0),window=form,anchor="nw")
        form.bind("<Configure>",lambda event:canvas.configure(scrollregion=canvas.bbox("all")))
        def resize(event):
            canvas.itemconfigure(window,width=event.width);self.selected_title.configure(wraplength=max(px(120),event.width-px(30)))
        canvas.bind("<Configure>",resize)
        def wheel(event):
            w=event.widget
            while w is not None:
                if w==form or w==canvas:
                    canvas.yview_scroll(-int(event.delta/120),"units");return
                w=getattr(w,"master",None)
        root.bind("<MouseWheel>",wheel,add="+")
        form.columnconfigure(0,weight=1,uniform="field");form.columnconfigure(1,weight=1,uniform="field")
        def label(text,row,col=0,span=1):
            ttk.Label(form,text=text,style="Panel.TLabel",font=(font[0],11,"bold")).grid(row=row,column=col,columnspan=span,sticky="w",pady=(px(8),px(4)))
        def entry(var,row,col=0,span=1):
            w=ttk.Entry(form,textvariable=var)
            w.grid(row=row,column=col,columnspan=span,sticky="ew",padx=(0,px(8)),pady=(0,px(4)));return w
        label("Difficulty",0);label("Format",0,1)
        ttk.Combobox(form,textvariable=self.difficulty,values=list(DIFFICULTIES),state="readonly").grid(row=1,column=0,sticky="ew",padx=(0,px(8)))
        ttk.Combobox(form,textvariable=self.fmt,values=["pcap","pcapng"],state="readonly").grid(row=1,column=1,sticky="ew",padx=(0,px(8)))
        label("Main flag (required)",2,span=2);entry(self.flag,3,span=2)
        label("Optional decoy flag",4,span=2);entry(self.decoy,5,span=2)
        label("Reproducible seed",6,span=2)
        seedframe=ttk.Frame(form,style="Panel.TFrame");seedframe.grid(row=7,column=0,columnspan=2,sticky="ew",padx=(0,px(8)))
        ttk.Entry(seedframe,textvariable=self.seed).pack(side="left",fill="x",expand=True)
        ttk.Button(seedframe,text="Randomize",command=lambda:self.seed.set(str(secrets.randbelow(2**63)))).pack(side="right",padx=(px(6),0))
        label("Noise flows (0–500)",8);label("Batch (1–20)",8,1)
        entry(self.noise,9);entry(self.count,9,1)
        label("Output directory",10,span=2)
        destframe=ttk.Frame(form,style="Panel.TFrame");destframe.grid(row=11,column=0,columnspan=2,sticky="ew",padx=(0,px(8)))
        ttk.Entry(destframe,textvariable=self.destination).pack(side="left",fill="x",expand=True)
        ttk.Button(destframe,text="Browse",command=self.browse).pack(side="right",padx=(px(6),0))
        ttk.Checkbutton(form,text="Create organizer answer sheets",variable=self.key).grid(row=12,column=0,columnspan=2,sticky="w",pady=(px(12),px(5)))
        action=ttk.Frame(right,style="Panel.TFrame",padding=(px(16),px(8),px(16),px(12)));action.pack(fill="x")
        ttk.Button(action,text="Generate capture",style="Primary.TButton",command=self.run).pack(fill="x")
        ttk.Label(action,text="Share only the public folder.",style="Muted.TLabel").pack(anchor="w",pady=(px(6),0))

    def filter(self):
        q=self.query.get().casefold().strip();group=self.category.get()
        self.visible=sorted([x for x in CATALOG if (group=="All protocols" or category(x)==group) and (q in x.casefold() or q in CATALOG[x].casefold())])
        self.listbox.delete(0,"end")
        for x in self.visible:self.listbox.insert("end",x)
        self.result_count.configure(text=f"{len(self.visible)} / {len(CATALOG)} variants")
        if self.visible:
            i=self.visible.index(self.variant.get()) if self.variant.get() in self.visible else 0
            self.listbox.selection_set(i);self.listbox.see(i);self.variant.set(self.visible[i]);self.hint.configure(text=CATALOG[self.visible[i]])
        else:self.variant.set("");self.hint.configure(text="No matching challenge types.")

    def on_select(self,event):
        selected=self.listbox.curselection()
        if selected:
            v=self.visible[selected[0]];self.variant.set(v);self.hint.configure(text=CATALOG[v])

    def browse(self):
        value=filedialog.askdirectory(initialdir=self.destination.get(),mustexist=True)
        if value:self.destination.set(value)

    def open_output(self):
        if self.last_output and self.last_output.is_dir():
            if sys.platform=="win32":os.startfile(str(self.last_output))
            else:messagebox.showinfo("Output",str(self.last_output))

    def run(self):
        try:
            parent=Path(self.destination.get()).expanduser()
            if not parent.is_dir():raise ValueError("Choose an existing output directory")
            count=int(self.count.get());seed=int(self.seed.get());noise=int(self.noise.get())
            if not 1<=count<=20:raise ValueError("Batch size must be 1–20")
            if seed+count-1>=2**63:raise ValueError("Seed plus batch size exceeds range")
            results=[generate(self.variant.get(),self.difficulty.get(),self.fmt.get(),self.flag.get(),self.decoy.get(),seed+i,noise) for i in range(count)]
            target=unique_folder(parent);public=target/"public";public.mkdir()
            if self.key.get():organizer=target/"organizer";organizer.mkdir()
            for i,(capture,key) in enumerate(results,1):
                name=f"challenge-{i:02d}";(public/f"{name}.{self.fmt.get()}").write_bytes(capture)
                if self.key.get():(organizer/f"{name}.json").write_text(json.dumps(key,indent=2,ensure_ascii=False),encoding="utf-8")
            self.status.set(f"Created {count} capture(s) · {target.name}")
            self.last_output=target;self.open_button.configure(state="normal")
            messagebox.showinfo("Generation complete",f"Saved {count} capture(s) to:\n{public}\n\nOnly distribute the public folder.")
        except (ValueError,OSError) as ex:
            self.status.set("Generation did not complete.");messagebox.showerror("Generation error",str(ex))

def main():
    enable_high_dpi()
    root=tk.Tk();app=Application(root)
    if sys.argv[1:]==["--gui-self-test"]:
        root.update_idletasks()
        assert len(app.visible)==len(CATALOG)
        app.category.set("HTTP");root.update_idletasks()
        assert app.visible and all(v.startswith("HTTP ") for v in app.visible)
        root.destroy();return
    root.mainloop()

if __name__=="__main__":
    if sys.argv[1:]==["--self-test"]:
        for format_name,magic in (("pcap",b"\xd4\xc3\xb2\xa1"),("pcapng",b"\x0a\x0d\x0d\x0a")):
            capture,key=generate("DNS TXT answer","Easy",format_name,"WSI{smoke_test}")
            if not capture.startswith(magic) or not key["packet_count"]:sys.exit(1)
        sys.exit(0)
    main()

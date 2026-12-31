"""PCAP CTF Generator | Maloy Roy Orko | Web Security Insights."""
import json
import hashlib
import os
from pathlib import Path
import secrets
import sys
import tempfile
import threading
import time
import webbrowser
from concurrent.futures import ThreadPoolExecutor
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from puzzle import ENCODINGS, CIPHERS, CLUES
from generator import CATALOG, DIFFICULTIES, NOISE_PROFILES, SEGMENTS, MAX_EXTRA_NOISE, generate, preview_batch

VERSION="1.5.0"

def asset(name):
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent)) / name

def unique_folder(parent):
    return Path(tempfile.mkdtemp(prefix="WSI-Challenge-",dir=parent))

def output_settings_file():
    if sys.platform=="win32":
        base=Path(os.environ.get("LOCALAPPDATA") or Path.home()/"AppData"/"Local")
    else:
        base=Path(os.environ.get("XDG_CONFIG_HOME") or Path.home()/".config")
    return base/"WSI-PCAP-Generator"/"settings.json"

def load_output_directory(settings_file):
    try:
        value=json.loads(settings_file.read_text(encoding="utf-8")).get("output_directory")
        if isinstance(value,str) and value and Path(value).is_absolute():
            return value
    except (OSError,ValueError,AttributeError):
        pass
    return ""

def save_output_directory(settings_file,selected):
    if not selected:raise ValueError("Choose an output directory")
    directory=Path(selected).expanduser()
    if not directory.is_absolute() or not directory.is_dir():
        raise ValueError("Select an existing absolute output directory")
    settings_file.parent.mkdir(parents=True,exist_ok=True)
    pending=None
    try:
        with tempfile.NamedTemporaryFile(mode="w",encoding="utf-8",dir=settings_file.parent,delete=False) as handle:
            pending=Path(handle.name)
            json.dump({"output_directory":str(directory)},handle,ensure_ascii=False,indent=2)
        os.replace(pending,settings_file)
    finally:
        if pending is not None:pending.unlink(missing_ok=True)
    return str(directory)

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

def size_text(n):
    if n<1024:return f"{n:,} B"
    if n<1024*1024:return f"{n/1024:,.2f} KiB"
    return f"{n/(1024*1024):,.2f} MiB"

def write_batch(parent,args,count,include_keys):
    results=[generate(*args[:5],args[5]+i,*args[6:]) for i in range(count)]
    if not include_keys and any(key.get("flag_puzzle",{}).get("clue_mode")=="Organizer handout" for _,key in results):
        raise ValueError("Enable organizer answer sheets for the handout clue")
    target=unique_folder(parent);public=target/"public";public.mkdir()
    if include_keys:organizer=target/"organizer";organizer.mkdir()
    checksums=[]
    for i,(capture,key) in enumerate(results,1):
        name=f"challenge-{i:02d}"
        filename=f"{name}.{args[2]}"
        (public/filename).write_bytes(capture)
        if include_keys:
            digest=hashlib.sha256(capture).hexdigest()
            key.update(capture_filename=filename,capture_sha256=digest,capture_bytes=len(capture))
            (organizer/f"{name}.json").write_text(json.dumps(key,indent=2,ensure_ascii=False),encoding="utf-8")
            checksums.append(f"{digest}  ../public/{filename}")
            if key.get("flag_puzzle",{}).get("clue_mode")=="Organizer handout":
                (organizer/f"{name}-clue.json").write_text(json.dumps(key["flag_puzzle"]["clue"],indent=2),encoding="utf-8")
    if include_keys:
        (organizer/"SHA256SUMS.txt").write_text("\n".join(checksums)+"\n",encoding="utf-8")
    return target,sum(len(x[0]) for x in results)

class Application:
    def __init__(self,root,settings_file=None):
        self.root=root
        self.settings_file=settings_file if settings_file is not None else output_settings_file()
        self.scale=configure_scaling(root)
        px=lambda n:max(1,round(n*self.scale))
        self.px=px
        root.title("WSI | PCAP CTF Generator")
        screen_w,screen_h=root.winfo_screenwidth(),root.winfo_screenheight()
        root.geometry(f"{min(px(1120),max(640,screen_w-40))}x{min(px(720),max(500,screen_h-100))}")
        root.minsize(min(px(880),max(640,screen_w-40)),min(px(600),max(480,screen_h-100)))
        root.configure(bg="#f3f3f3")
        try:root.iconbitmap(str(asset("wsi.ico")))
        except tk.TclError:pass
        style=ttk.Style(root);style.theme_use("clam")
        font=("Segoe UI",10) if sys.platform=="win32" else ("TkDefaultFont",10)
        self.font=font
        style.configure(".",font=font,background="#f3f3f3",foreground="#171717")
        style.configure("TFrame",background="#f3f3f3")
        style.configure("Panel.TFrame",background="#ffffff")
        style.configure("Panel.TLabel",background="#ffffff",foreground="#171717")
        style.configure("Muted.TLabel",background="#ffffff",foreground="#454545")
        style.configure("TEntry",padding=px(5),fieldbackground="#ffffff",foreground="#151515",bordercolor="#858585",lightcolor="#ffffff",darkcolor="#ffffff",insertcolor="#151515")
        style.configure("TCombobox",padding=px(5),fieldbackground="#ffffff",foreground="#151515",bordercolor="#858585",arrowcolor="#171717")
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
        self.noise_profile=tk.StringVar(value="Mixed office");self.segment_mode=tk.StringVar(value="Preset")
        self.noise_override=tk.StringVar(value="")
        self.cipher=tk.StringVar(value="None")
        self.encoding_layers=[tk.StringVar(value="None") for _ in range(3)]
        self.clue_mode=tk.StringVar(value="In capture")
        self.preview_text=tk.StringVar(value="Calculating capture size…")
        self.preview_pool=ThreadPoolExecutor(max_workers=1)
        self.preview_timer=None;self.preview_cancel=None;self.preview_future=None;self.preview_id=0
        self.build_future=None;self.build_pool=ThreadPoolExecutor(max_workers=1)
        self.destination=tk.StringVar(value=load_output_directory(self.settings_file))
        self.key=tk.BooleanVar(value=True)
        status="Ready · Output folder saved" if self.destination.get() else "Choose an output folder on first generation"
        if self.destination.get() and not Path(self.destination.get()).is_dir():
            status="Saved output unavailable · reconnect or change folder"
        self.status=tk.StringVar(value=status)
        self.last_output=None

        header=tk.Frame(root,bg="#171717",padx=px(24),pady=px(8));header.pack(fill="x")
        try:
            photo=tk.PhotoImage(file=str(asset("logo.png")))
            factor=max(1,round(photo.width()/px(44)))
            self.brand_image=photo.subsample(factor,factor)
            brand=tk.Label(header,image=self.brand_image,bg="#171717",cursor="hand2")
        except tk.TclError:
            brand=tk.Label(header,text="WSI",bg="#ffffff",fg="#171717",font=(font[0],21,"bold"),cursor="hand2")
        brand.pack(side="left",padx=(0,px(12)))
        brand.bind("<Button-1>",lambda _event:webbrowser.open("https://websecurityinsights.my.id/"))
        title=tk.Frame(header,bg="#171717");title.pack(side="left",fill="x",expand=True)
        tk.Label(title,text="PCAP CTF Generator",font=(font[0],19,"bold"),bg="#171717",fg="#ffffff").pack(anchor="w")
        credit=tk.Label(title,text="Maloy Roy Orko | Web Security Insights",font=(font[0],10,"underline"),bg="#171717",fg="#e4e4e4",cursor="hand2")
        credit.pack(anchor="w")
        credit.bind("<Button-1>",lambda _event:webbrowser.open("https://websecurityinsights.my.id/"))
        self.manual_button=ttk.Button(header,text="Manual",command=self.open_manual)
        self.manual_button.pack(side="right",padx=(px(8),0))
        tk.Label(header,text="v"+VERSION,bg="#171717",fg="#ffffff",font=(font[0],11,"bold")).pack(side="right",padx=(px(8),0))

        footer=tk.Frame(root,bg="#ffffff",padx=px(16),pady=px(6));footer.pack(side="bottom",fill="x")
        footer.columnconfigure(0,weight=1)
        self.preview_label=tk.Label(footer,textvariable=self.preview_text,width=1,anchor="w",bg="#ffffff",fg="#171717",font=(font[0],11,"bold"),justify="left")
        self.preview_label.grid(row=0,column=0,sticky="ew",padx=(0,px(8)))
        self.generate_button=ttk.Button(footer,text="Generate capture",style="Primary.TButton",command=self.run)
        self.generate_button.grid(row=0,column=1,rowspan=2,sticky="ns",padx=(px(6),0))
        self.open_button=ttk.Button(footer,text="Open output folder",command=self.open_output,state="disabled")
        self.open_button.grid(row=2,column=1,sticky="ew",pady=(px(3),0))
        tk.Label(footer,textvariable=self.status,anchor="w",bg="#ffffff",fg="#171717",font=(font[0],10)).grid(row=1,column=0,sticky="ew")
        tk.Label(footer,text="Share only the public folder.",anchor="w",bg="#ffffff",fg="#454545",font=(font[0],9)).grid(row=2,column=0,sticky="ew")
        self.preview_label.bind("<Configure>",lambda event:self.preview_label.configure(wraplength=max(px(100),event.width-px(8))))
        body=ttk.Frame(root,padding=px(8));body.pack(fill="both",expand=True)
        body.columnconfigure(0,weight=2,uniform="panels");body.columnconfigure(1,weight=3,uniform="panels");body.rowconfigure(0,weight=1)
        left=ttk.Frame(body,style="Panel.TFrame",padding=px(10));left.grid(row=0,column=0,sticky="nsew",padx=(0,px(10)))
        right=ttk.Frame(body,style="Panel.TFrame");right.grid(row=0,column=1,sticky="nsew")
        ttk.Label(left,text="Challenge catalogue",style="Panel.TLabel",font=(font[0],16,"bold")).pack(anchor="w")
        ttk.Label(left,text="Protocol",style="Panel.TLabel").pack(anchor="w",pady=(px(6),px(3)))
        categories=["All protocols"]+sorted({category(x) for x in CATALOG})
        ttk.Combobox(left,textvariable=self.category,values=categories,state="readonly").pack(fill="x")
        ttk.Label(left,text="Search variants",style="Panel.TLabel").pack(anchor="w",pady=(px(5),px(3)))
        ttk.Entry(left,textvariable=self.query).pack(fill="x",pady=(0,px(8)))
        self.result_count=ttk.Label(left,style="Muted.TLabel");self.result_count.pack(anchor="w",pady=(0,px(6)))
        listframe=ttk.Frame(left,style="Panel.TFrame");listframe.pack(fill="both",expand=True)
        self.listbox=tk.Listbox(listframe,activestyle="none",exportselection=False,bg="#ffffff",fg="#151515",selectbackground="#171717",selectforeground="#ffffff",font=(font[0],12),highlightthickness=px(1),highlightbackground="#999999",highlightcolor="#171717",relief="flat")
        scroll=ttk.Scrollbar(listframe,command=self.listbox.yview);self.listbox.configure(yscrollcommand=scroll.set)
        self.listbox.pack(side="left",fill="both",expand=True);scroll.pack(side="right",fill="y")
        self.listbox.bind("<<ListboxSelect>>",self.on_select)
        self.query.trace_add("write",lambda *_:self.filter());self.category.trace_add("write",lambda *_:self.filter())
        self.hint=ttk.Label(left,style="Muted.TLabel",wraplength=px(300),justify="left");self.hint.pack(side="bottom",fill="x",pady=(px(5),0),before=listframe)
        left.bind("<Configure>",lambda event:self.hint.configure(wraplength=max(px(120),event.width-px(30))))
        self.filter()

        top=ttk.Frame(right,style="Panel.TFrame",padding=(px(10),px(8)));top.pack(fill="x")
        ttk.Label(top,text="Challenge settings",style="Panel.TLabel",font=(font[0],15,"bold")).pack(anchor="w")
        self.selected_title=ttk.Label(top,textvariable=self.variant,style="Muted.TLabel",wraplength=px(390));self.selected_title.pack(anchor="w")
        top.bind("<Configure>",lambda event:self.selected_title.configure(wraplength=max(px(100),event.width-px(20))))
        tabs=ttk.Notebook(right);tabs.pack(fill="both",expand=True,padx=px(6),pady=(0,px(6)))
        style.configure("TNotebook.Tab",padding=(px(10),px(5)))
        style.map("TNotebook.Tab",background=[("selected","#ffffff")],foreground=[("selected","#171717")])
        self.tabs=tabs
        core=ttk.Frame(tabs,style="Panel.TFrame",padding=px(8));tabs.add(core,text="Flags & traffic")
        advanced=ttk.Frame(tabs,style="Panel.TFrame",padding=px(8));tabs.add(advanced,text="Advanced & output")
        puzzle=ttk.Frame(tabs,style="Panel.TFrame",padding=px(8));tabs.insert(1,puzzle,text="Flag puzzle")
        self.core=core;self.advanced=advanced;self.puzzle=puzzle
        for frame in (core,advanced,puzzle):frame.columnconfigure(1,weight=1)
        def field(frame,text,row,var,values=None):
            ttk.Label(frame,text=text,style="Panel.TLabel",font=(font[0],10,"bold")).grid(row=row,column=0,sticky="w",padx=(0,px(9)),pady=px(3))
            w=ttk.Entry(frame,textvariable=var) if values is None else ttk.Combobox(frame,textvariable=var,values=values,state="readonly")
            w.grid(row=row,column=1,sticky="ew",pady=px(3));return w
        self.flag_entry=field(core,"Main flag *",0,self.flag)
        self.decoy_entry=field(core,"Decoy flag (optional)",1,self.decoy)
        self.difficulty_field=field(core,"Difficulty",2,self.difficulty,list(DIFFICULTIES))
        self.format_field=field(core,"Capture format",3,self.fmt,["pcap","pcapng"])
        self.profile_field=field(core,"Background traffic",4,self.noise_profile,NOISE_PROFILES)
        self.noise_entry=field(core,"Extra flows (0–1500)",5,self.noise)
        self.noise_summary=tk.StringVar()
        ttk.Label(core,textvariable=self.noise_summary,style="Muted.TLabel",justify="left").grid(row=6,column=0,columnspan=2,sticky="ew",pady=(px(4),0))
        def update_noise(*_):
            try:
                base=int(self.noise_override.get()) if self.noise_override.get().strip() else DIFFICULTIES[self.difficulty.get()]
                extra=int(self.noise.get())
                if not 0<=base<=MAX_EXTRA_NOISE or not 0<=extra<=MAX_EXTRA_NOISE:raise ValueError
                value=f"Background flows: {base+extra:,} ({base:,} base + {extra:,} extra)" if self.noise_profile.get()!="None" else "Background flows: 0 (profile disabled)"
            except (ValueError,KeyError):value="Enter valid noise settings."
            self.noise_summary.set(value)
        for var in (self.noise,self.noise_override,self.noise_profile,self.difficulty):var.trace_add("write",update_noise)
        update_noise()
        self.cipher_field=field(puzzle,"Encryption",0,self.cipher,CIPHERS)
        self.layer_fields=[field(puzzle,f"Encoding layer {i+1}",i+1,var,ENCODINGS) for i,var in enumerate(self.encoding_layers)]
        self.clue_field=field(puzzle,"Solution clue",4,self.clue_mode,CLUES)
        ttk.Label(puzzle,text="Encryption runs first; layers apply in order. Players reverse the layers, then decrypt.",style="Muted.TLabel",wraplength=px(300),justify="left").grid(row=5,column=0,columnspan=2,sticky="ew",pady=px(4))
        ttk.Label(puzzle,text="Organizer handout: distribute the separate clue JSON when needed. Exercise keys are not for secure storage.",style="Muted.TLabel",wraplength=px(300),justify="left").grid(row=6,column=0,columnspan=2,sticky="ew",pady=px(4))
        self.seed_entry=field(advanced,"Seed",0,self.seed)
        ttk.Button(advanced,text="Randomize seed",command=lambda:self.seed.set(str(secrets.randbelow(2**63)))).grid(row=1,column=1,sticky="e",pady=(0,px(2)))
        self.count_entry=field(advanced,"Batch (1–20)",2,self.count)
        self.override_entry=field(advanced,"Base noise override",3,self.noise_override)
        self.segment_field=field(advanced,"TCP segmentation",4,self.segment_mode,list(SEGMENTS))
        ttk.Label(advanced,text="Saved output folder",style="Panel.TLabel",font=(font[0],10,"bold")).grid(row=5,column=0,sticky="w",padx=(0,px(8)))
        destframe=ttk.Frame(advanced,style="Panel.TFrame");destframe.grid(row=5,column=1,sticky="ew",pady=px(3))
        self.dest_entry=ttk.Entry(destframe,textvariable=self.destination,state="readonly");self.dest_entry.pack(side="left",fill="x",expand=True)
        self.browse_button=ttk.Button(destframe,text="Change",command=self.browse);self.browse_button.pack(side="right",padx=(px(4),0))
        self.key_check=ttk.Checkbutton(advanced,text="Create organizer answer sheets + SHA-256",variable=self.key);self.key_check.grid(row=6,column=0,columnspan=2,sticky="w",pady=px(3))
        ttk.Label(advanced,text="Blank base override uses difficulty preset.",style="Muted.TLabel").grid(row=7,column=0,columnspan=2,sticky="w")
        for var in (self.variant,self.difficulty,self.fmt,self.flag,self.decoy,self.seed,self.noise,self.count,self.noise_profile,self.noise_override,self.segment_mode,self.cipher,*self.encoding_layers,self.clue_mode,self.key):
            var.trace_add("write",self.schedule_preview)
        root.protocol("WM_DELETE_WINDOW",self.close)
        self.schedule_preview()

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
        if self.build_future is not None and not self.build_future.done():return False
        current=self.destination.get()
        initial=current if current and Path(current).is_dir() else str(Path.home())
        value=filedialog.askdirectory(title="Choose permanent output folder",initialdir=initial,mustexist=True)
        if not value:return False
        try:
            saved=save_output_directory(self.settings_file,value)
        except (OSError,ValueError) as ex:
            messagebox.showerror("Cannot save output folder",str(ex));return False
        self.destination.set(saved)
        self.status.set("Output folder saved · Ready")
        return True

    def open_manual(self):
        page=asset("docs/manual.html")
        if not page.is_file():
            messagebox.showerror("Manual","The bundled manual is missing.");return
        if not webbrowser.open(page.as_uri()):
            messagebox.showinfo("Manual",str(page))

    def open_output(self):
        if self.last_output and self.last_output.is_dir():
            if sys.platform=="win32":os.startfile(str(self.last_output))
            else:messagebox.showinfo("Output",str(self.last_output))

    def settings(self,preview=False):
        count=int(self.count.get());seed=int(self.seed.get());noise=int(self.noise.get())
        if not 1<=count<=20:raise ValueError("Batch size must be 1–20")
        if not 0<=seed<2**63 or seed+count-1>=2**63:raise ValueError("Seed is out of range")
        if not 0<=noise<=MAX_EXTRA_NOISE:raise ValueError("Extra flows are out of range")
        override=int(self.noise_override.get()) if self.noise_override.get().strip() else None
        if override is not None and not 0<=override<=MAX_EXTRA_NOISE:raise ValueError("Base noise override is out of range")
        flag=self.flag.get();placeholder=preview and not flag.strip()
        if placeholder:flag="WSI{preview_example}"
        if placeholder and self.decoy.get()==flag:flag="WSI{preview_placeholder}"
        puzzle=(self.cipher.get(),tuple(var.get() for var in self.encoding_layers),self.clue_mode.get())
        if puzzle[2]=="Organizer handout" and (puzzle[0]!="None" or any(x!="None" for x in puzzle[1])) and not self.key.get():
            raise ValueError("Enable organizer answer sheets for the handout clue")
        args=(self.variant.get(),self.difficulty.get(),self.fmt.get(),flag,self.decoy.get(),seed,noise,self.noise_profile.get(),self.segment_mode.get(),override,puzzle)
        return args,count,placeholder

    def schedule_preview(self,*_):
        self.preview_id+=1
        if self.preview_cancel:self.preview_cancel.set()
        if self.preview_timer:self.root.after_cancel(self.preview_timer)
        self.preview_text.set("Calculating capture size…")
        current=self.preview_id
        self.preview_timer=self.root.after(300,lambda:self.start_preview(current))

    def start_preview(self,current):
        self.preview_timer=None
        if current!=self.preview_id:return
        try:args,count,placeholder=self.settings(preview=True)
        except ValueError as ex:
            self.preview_text.set(f"Preview unavailable · {ex}");return
        cancel=threading.Event();self.preview_cancel=cancel
        future=self.preview_pool.submit(preview_batch,*args[:-1],count,cancel,args[-1])
        self.preview_future=future
        def poll():
            if current!=self.preview_id:return
            if not future.done():self.root.after(120,poll);return
            try:
                result=future.result()
                if result is None:return
                total,packets=result
                label="Estimate (sample flag)" if placeholder else "Capture size"
                self.preview_text.set(f"{label}: {size_text(total)} · {packets:,} packets · {count} file(s)")
            except (ValueError,OSError) as ex:
                self.preview_text.set(f"Preview unavailable · {ex}")
            except Exception:
                self.preview_text.set("Preview unavailable")
        self.root.after(120,poll)

    def run(self):
        if self.build_future is not None and not self.build_future.done():return
        try:
            args,count,_=self.settings()
            if not args[3].strip():raise ValueError("Enter the main flag")
            if not self.destination.get() and not self.browse():return
            parent=Path(self.destination.get())
            if not parent.is_dir():raise ValueError("Saved output folder is unavailable. Reconnect the drive or change the folder in Advanced & output.")
        except (ValueError,OSError) as ex:
            messagebox.showerror("Generation error",str(ex));return
        self.generate_button.configure(state="disabled");self.browse_button.configure(state="disabled")
        self.status.set("Generating capture(s)…")
        self.build_future=self.build_pool.submit(write_batch,parent,args,count,self.key.get())
        def poll():
            if not self.build_future.done():self.root.after(120,poll);return
            self.generate_button.configure(state="normal");self.browse_button.configure(state="normal")
            try:
                target,total=self.build_future.result()
                self.status.set(f"Created {count} capture(s) · {size_text(total)}")
                self.last_output=target;self.open_button.configure(state="normal")
                messagebox.showinfo("Generation complete",f"Saved {count} capture(s) to:\n{target/'public'}\n\nOnly distribute the public folder.")
            except (ValueError,OSError) as ex:
                self.status.set("Generation did not complete.");messagebox.showerror("Generation error",str(ex))
            except Exception:
                self.status.set("Generation did not complete.");messagebox.showerror("Generation error","Unexpected generation error.")
        self.root.after(120,poll)

    def close(self):
        if self.build_future is not None and not self.build_future.done():
            messagebox.showinfo("Generation in progress","Please wait for generation to finish before closing.");return
        if self.preview_cancel:self.preview_cancel.set()
        if self.preview_timer:self.root.after_cancel(self.preview_timer)
        self.preview_pool.shutdown(wait=False,cancel_futures=True)
        self.build_pool.shutdown(wait=False,cancel_futures=True)
        self.root.destroy()

def main():
    enable_high_dpi()
    testing=sys.argv[1:]==["--gui-self-test"]
    test_dir=tempfile.TemporaryDirectory() if testing else None
    config=Path(test_dir.name)/"config"/"settings.json" if testing else None
    root=tk.Tk();app=Application(root,config)
    if testing:
        root.update()
        assert asset("logo.png").is_file() and asset("docs/manual.html").is_file()
        assert hasattr(app,"brand_image")
        opened=[];original_open=webbrowser.open
        webbrowser.open=lambda url:opened.append(url) or True
        try:
            app.manual_button.invoke()
        finally:
            webbrowser.open=original_open
        assert opened==[asset("docs/manual.html").as_uri()]
        def visible(widget):
            assert widget.winfo_viewable(), str(widget)
            x,y=widget.winfo_rootx(),widget.winfo_rooty()
            right,bottom=x+widget.winfo_width(),y+widget.winfo_height()
            parent=widget.master
            while parent is not None:
                px,py=parent.winfo_rootx(),parent.winfo_rooty()
                assert x>=px-1 and y>=py-1, str(widget)
                assert right<=px+parent.winfo_width()+1 and bottom<=py+parent.winfo_height()+1, str(widget)
                parent=parent.master
        for geometry in (root.geometry(), f"{root.minsize()[0]}x{root.minsize()[1]}"):
            root.geometry(geometry);root.update()
            app.tabs.select(app.core);root.update()
            for widget in (app.flag_entry,app.decoy_entry,app.difficulty_field,app.format_field,app.profile_field,app.noise_entry,app.preview_label,app.generate_button,app.open_button,app.manual_button):
                visible(widget)
            app.tabs.select(app.puzzle);root.update()
            for widget in (app.cipher_field,*app.layer_fields,app.clue_field,app.preview_label,app.generate_button):
                visible(widget)
            app.tabs.select(app.advanced);root.update()
            for widget in (app.seed_entry,app.count_entry,app.override_entry,app.segment_field,app.dest_entry,app.key_check,app.preview_label,app.generate_button):
                visible(widget)
        app.tabs.select(app.core)
        assert len(app.visible)==len(CATALOG)
        app.category.set("HTTP");root.update()
        assert app.visible and all(v.startswith("HTTP ") for v in app.visible)
        app.variant.set("HTTP response body");app.difficulty.set("Easy");app.seed.set("42")
        app.noise_profile.set("Mixed office");app.noise_override.set("0")
        def check_preview():
            args,count,placeholder=app.settings(preview=True)
            size,packets=preview_batch(*args[:-1],count,puzzle=args[-1])
            deadline=time.monotonic()+10
            expected=f"{size_text(size)} · {packets:,} packets · {count} file(s)"
            while time.monotonic()<deadline:
                root.update()
                if expected in app.preview_text.get() and app.preview_text.get().startswith("Estimate" if placeholder else "Capture size:"):break
                time.sleep(0.04)
            assert expected in app.preview_text.get(), app.preview_text.get()
            return size,packets
        check_preview()
        app.flag.set("WSI{test}");base_size,base_packets=check_preview()
        app.flag.set("WSI{a_longer_test_flag}");assert check_preview()[0]>base_size
        app.decoy.set("WSI{draft}");assert check_preview()[0]>base_size
        app.noise.set("12");size,packets=check_preview();assert packets>base_packets
        assert "12 (0 base + 12 extra)" in app.noise_summary.get()
        app.cipher.set("AES-256-GCM");app.encoding_layers[0].set("Base32")
        app.encoding_layers[1].set("Reverse text");check_preview()
        app.clue_mode.set("Organizer handout")
        app.count.set("2");size,packets=check_preview()
        with tempfile.TemporaryDirectory(dir=test_dir.name) as folder:
            assert app.destination.get()==""
            original_dialog=filedialog.askdirectory
            filedialog.askdirectory=lambda **_kw:folder
            try:
                assert app.browse()
            finally:
                filedialog.askdirectory=original_dialog
            assert load_output_directory(config)==folder
            errors=[]
            original_info,original_error=messagebox.showinfo,messagebox.showerror
            messagebox.showinfo=lambda *_args,**_kw:None
            messagebox.showerror=lambda *args,**_kw:errors.append(args)
            try:
                app.generate_button.invoke()
                deadline=time.monotonic()+15
                while app.last_output is None and not errors and time.monotonic()<deadline:
                    root.update();time.sleep(0.04)
                assert not errors,errors
                assert app.last_output is not None
                assert app.last_output.parent==Path(folder)
                assert sum(p.stat().st_size for p in (app.last_output/"public").glob("*.pcapng"))==size
                assert len(list((app.last_output/"organizer").glob("*-clue.json")))==2
                assert json.loads((app.last_output/"organizer"/"challenge-01.json").read_text())["main_flag"]=="WSI{a_longer_test_flag}"
            finally:
                messagebox.showinfo,messagebox.showerror=original_info,original_error
            app.close()
            restarted=tk.Tk();second=Application(restarted,config)
            assert second.destination.get()==folder
            assert "saved" in second.status.get()
            second.close()
        missing_root=tk.Tk();missing_app=Application(missing_root,config)
        assert missing_app.destination.get()==folder
        assert "unavailable" in missing_app.status.get()
        missing_app.close();test_dir.cleanup();return
    root.mainloop()

if __name__=="__main__":
    if sys.argv[1:]==["--self-test"]:
        for format_name,magic in (("pcap",b"\xd4\xc3\xb2\xa1"),("pcapng",b"\x0a\x0d\x0d\x0a")):
            capture,key=generate("DNS TXT answer","Easy",format_name,"WSI{smoke_test}")
            if not capture.startswith(magic) or not key["packet_count"]:sys.exit(1)
        sys.exit(0)
    main()

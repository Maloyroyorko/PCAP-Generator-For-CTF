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

VERSION="1.1.0"
def asset(name):
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent)) / name

def unique_folder(parent):
    return Path(tempfile.mkdtemp(prefix="WSI-Challenge-",dir=parent))

class Application:
    def __init__(self, root):
        self.root=root
        root.title("WSI | PCAP CTF Generator")
        root.geometry("970x710");root.minsize(910,680)
        root.configure(bg="#f5f5f5")
        try: root.iconbitmap(str(asset("wsi.ico")))
        except tk.TclError: pass
        style=ttk.Style(root);style.theme_use("clam")
        style.configure(".",font=("Segoe UI",10),background="#f5f5f5",foreground="#161616")
        style.configure("TFrame",background="#f5f5f5")
        style.configure("Panel.TFrame",background="#ffffff")
        style.configure("Panel.TLabel",background="#ffffff")
        style.configure("TButton",padding=8)
        style.configure("Primary.TButton",background="#161616",foreground="#ffffff",padding=12,font=("Segoe UI",11,"bold"))
        style.map("Primary.TButton",background=[("active","#333333")])
        self.query=tk.StringVar();self.variant=tk.StringVar(value=next(iter(CATALOG)))
        self.difficulty=tk.StringVar(value="Medium");self.fmt=tk.StringVar(value="pcapng")
        self.flag=tk.StringVar(value="");self.decoy=tk.StringVar(value="");self.seed=tk.StringVar(value=str(secrets.randbelow(2**63)))
        self.noise=tk.StringVar(value="0");self.count=tk.StringVar(value="1")
        self.destination=tk.StringVar(value=str(Path.home()/"Documents"))
        if not Path(self.destination.get()).is_dir(): self.destination.set(str(Path.home()))
        self.key=tk.BooleanVar(value=True);self.status=tk.StringVar(value="Ready · Offline synthetic generation")
        header=tk.Frame(root,bg="#161616",height=92);header.pack(fill="x");header.pack_propagate(False)
        tk.Label(header,text="WSI",bg="#ffffff",fg="#111111",font=("Segoe UI",21,"bold"),padx=12,pady=3).pack(side="left",padx=(24,18))
        title=tk.Frame(header,bg="#161616");title.pack(side="left")
        tk.Label(title,text="PCAP CTF Generator",font=("Segoe UI",22,"bold"),bg="#161616",fg="white").pack(anchor="w")
        tk.Label(title,text="Maloy Roy Orko | Web Security Insights",font=("Segoe UI",10),bg="#161616",fg="#d0d0d0").pack(anchor="w")
        tk.Label(header,text="v"+VERSION,bg="#161616",fg="#e0e0e0",font=("Segoe UI",10)).pack(side="right",padx=24)
        body=ttk.Frame(root,padding=20);body.pack(fill="both",expand=True)
        body.columnconfigure(0,weight=2);body.columnconfigure(1,weight=3);body.rowconfigure(0,weight=1)
        left=ttk.Frame(body,style="Panel.TFrame",padding=16);left.grid(row=0,column=0,sticky="nsew",padx=(0,12))
        right=ttk.Frame(body,style="Panel.TFrame",padding=16);right.grid(row=0,column=1,sticky="nsew")
        right.columnconfigure(0,weight=1);right.columnconfigure(1,weight=1)
        ttk.Label(left,text="Challenge catalogue",style="Panel.TLabel",font=("Segoe UI",15,"bold")).pack(anchor="w")
        ttk.Label(left,text="Search by protocol or technique",style="Panel.TLabel").pack(anchor="w",pady=(6,4))
        ttk.Entry(left,textvariable=self.query).pack(fill="x",pady=(0,10))
        listframe=ttk.Frame(left);listframe.pack(fill="both",expand=True)
        self.listbox=tk.Listbox(listframe,activestyle="none",exportselection=False,bg="#ffffff",fg="#151515",selectbackground="#222222",selectforeground="white",font=("Segoe UI",10),highlightthickness=1,highlightbackground="#d5d5d5",relief="flat")
        scroll=ttk.Scrollbar(listframe,command=self.listbox.yview);self.listbox.configure(yscrollcommand=scroll.set)
        self.listbox.pack(side="left",fill="both",expand=True);scroll.pack(side="right",fill="y")
        self.listbox.bind("<<ListboxSelect>>",self.on_select);self.query.trace_add("write",lambda *_:self.filter())
        self.hint=ttk.Label(left,style="Panel.TLabel",wraplength=310,justify="left");self.hint.pack(fill="x",pady=(10,0))
        self.filter()
        ttk.Label(right,text="Challenge settings",style="Panel.TLabel",font=("Segoe UI",15,"bold")).grid(row=0,column=0,columnspan=2,sticky="w",pady=(0,10))
        def label(text,row,col=0,span=1):
            ttk.Label(right,text=text,style="Panel.TLabel").grid(row=row,column=col,columnspan=span,sticky="w",pady=(6,3))
        def entry(var,row,col=0,span=1):
            w=ttk.Entry(right,textvariable=var);w.grid(row=row,column=col,columnspan=span,sticky="ew",padx=(0,8),pady=(0,4));return w
        label("Difficulty",1);label("Format",1,1)
        ttk.Combobox(right,textvariable=self.difficulty,values=list(DIFFICULTIES),state="readonly").grid(row=2,column=0,sticky="ew",padx=(0,8))
        ttk.Combobox(right,textvariable=self.fmt,values=["pcap","pcapng"],state="readonly").grid(row=2,column=1,sticky="ew",padx=(0,8))
        label("Main flag (required)",3,span=2);entry(self.flag,4,span=2)
        label("AI-decoy flag / optional draft clue",5,span=2);entry(self.decoy,6,span=2)
        label("Reproducible seed",7,span=2)
        seedframe=ttk.Frame(right,style="Panel.TFrame");seedframe.grid(row=8,column=0,columnspan=2,sticky="ew",padx=(0,8))
        ttk.Entry(seedframe,textvariable=self.seed).pack(side="left",fill="x",expand=True)
        ttk.Button(seedframe,text="Randomize",command=lambda:self.seed.set(str(secrets.randbelow(2**63)))).pack(side="right",padx=(6,0))
        label("Extra noise flows (0–500)",9);label("Batch size (1–20)",9,1)
        entry(self.noise,10);entry(self.count,10,1)
        label("Output directory",11,span=2)
        destframe=ttk.Frame(right,style="Panel.TFrame");destframe.grid(row=12,column=0,columnspan=2,sticky="ew",padx=(0,8))
        ttk.Entry(destframe,textvariable=self.destination).pack(side="left",fill="x",expand=True)
        ttk.Button(destframe,text="Browse",command=self.browse).pack(side="right",padx=(6,0))
        ttk.Checkbutton(right,text="Create separate organizer answer sheets",variable=self.key).grid(row=13,column=0,columnspan=2,sticky="w",pady=(12,8))
        ttk.Button(right,text="Generate capture",style="Primary.TButton",command=self.run).grid(row=14,column=0,columnspan=2,sticky="ew",pady=(8,0))
        ttk.Label(right,textvariable=self.status,style="Panel.TLabel",wraplength=430).grid(row=15,column=0,columnspan=2,sticky="w",pady=(10,0))
        tk.Label(root,text="Synthetic, local-only captures  •  Publish the public folder only; organizer files contain answers.",anchor="w",bg="#e7e7e7",fg="#333333",padx=22,pady=9,font=("Segoe UI",9)).pack(fill="x")
    def filter(self):
        q=self.query.get().casefold().strip()
        self.visible=[x for x in CATALOG if q in x.casefold() or q in CATALOG[x].casefold()]
        self.listbox.delete(0,"end")
        for x in self.visible:self.listbox.insert("end",x)
        if self.visible:
            i=self.visible.index(self.variant.get()) if self.variant.get() in self.visible else 0
            self.listbox.selection_set(i);self.variant.set(self.visible[i]);self.hint.configure(text=CATALOG[self.visible[i]])
        else:
            self.variant.set("");self.hint.configure(text="No matching challenge types.")
    def on_select(self,event):
        selected=self.listbox.curselection()
        if selected:
            v=self.visible[selected[0]];self.variant.set(v);self.hint.configure(text=CATALOG[v])
    def browse(self):
        value=filedialog.askdirectory(initialdir=self.destination.get(),mustexist=True)
        if value:self.destination.set(value)
    def run(self):
        try:
            parent=Path(self.destination.get()).expanduser()
            if not parent.is_dir(): raise ValueError("Choose an existing output directory")
            count=int(self.count.get());seed=int(self.seed.get());noise=int(self.noise.get())
            if not 1<=count<=20: raise ValueError("Batch size must be 1–20")
            if seed+count-1>=2**63: raise ValueError("Seed plus batch size exceeds range")
            results=[generate(self.variant.get(),self.difficulty.get(),self.fmt.get(),self.flag.get(),self.decoy.get(),seed+i,noise) for i in range(count)]
            target=unique_folder(parent);public=target/"public";public.mkdir()
            if self.key.get(): organizer=target/"organizer";organizer.mkdir()
            for i,(capture,key) in enumerate(results,1):
                name=f"challenge-{i:02d}";(public/f"{name}.{self.fmt.get()}").write_bytes(capture)
                if self.key.get(): (organizer/f"{name}.json").write_text(json.dumps(key,indent=2,ensure_ascii=False),encoding="utf-8")
            self.status.set(f"Created {count} capture(s) · {target.name}")
            messagebox.showinfo("Generation complete",f"Saved {count} capture(s) to:\n{public}\n\nOnly distribute the public folder.")
        except (ValueError,OSError) as ex:
            self.status.set("Generation did not complete.");messagebox.showerror("Generation error",str(ex))
def main():
    root=tk.Tk();Application(root);root.mainloop()
if __name__=="__main__":
    if sys.argv[1:]==["--self-test"]:
        for format_name,magic in (("pcap",b"\xd4\xc3\xb2\xa1"),("pcapng",b"\x0a\x0d\x0d\x0a")):
            capture,key=generate("DNS TXT answer","Easy",format_name,"WSI{smoke_test}")
            if not capture.startswith(magic) or not key["packet_count"]:
                sys.exit(1)
        sys.exit(0)
    main()

#!/usr/bin/env python3
"""
🥦 BROCCOLI GUI - USES ENHANCED PLATFORM DETECTOR
Properly integrated with platform_detector.py module
"""
import sys
import os
from pathlib import Path
from datetime import datetime
import subprocess
import threading
import queue
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext

# Import enhanced platform detector
try:
    from platform_detector import PlatformDetector
    HAVE_DETECTOR = True
except ImportError:
    HAVE_DETECTOR = False
    print("⚠️ Warning: platform_detector.py not found")
    print("   Place platform_detector.py in the same folder for enhanced detection")


class BroccoliGUI:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("🥦 Broccoli Security Auditor")
        
        # Get screen dimensions
        screen_width = self.root.winfo_screenwidth()
        screen_height = self.root.winfo_screenheight()
        
        # Set window to 80% of screen
        window_width = int(screen_width * 0.8)
        window_height = int(screen_height * 0.8)
        
        # Center window
        x = (screen_width - window_width) // 2
        y = (screen_height - window_height) // 2
        
        self.root.geometry(f"{window_width}x{window_height}+{x}+{y}")
        self.root.minsize(1000, 600)
        
        # State
        self.files = []
        self.auditing = False
        self.audit_queue = queue.Queue()
        
        # Setup
        self.setup_style()
        self.create_ui()
        
    def setup_style(self):
        """Configure ttk styles"""
        style = ttk.Style()
        style.theme_use('clam')
        style.configure('Title.TLabel', font=('Arial', 14, 'bold'))
        style.configure('TButton', font=('Arial', 10))
        style.configure('Start.TButton', font=('Arial', 14, 'bold'))
        
    def create_ui(self):
        """Create the user interface"""
        main = ttk.Frame(self.root, padding="10")
        main.pack(fill="both", expand=True)
        
        main.grid_columnconfigure(0, weight=0, minsize=400)
        main.grid_columnconfigure(1, weight=1)
        main.grid_rowconfigure(0, weight=1)
        
        left = self.create_left_panel(main)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 5))
        
        right = self.create_right_panel(main)
        right.grid(row=0, column=1, sticky="nsew", padx=(5, 0))
        
    def create_left_panel(self, parent):
        """Create left control panel"""
        frame = ttk.Frame(parent)
        
        # Title shows detection mode
        title_text = "Files & Settings"
    
        
        ttk.Label(frame, text=f"📁 {title_text}", style='Title.TLabel').pack(pady=10)
        
        # File section
        file_frame = ttk.LabelFrame(frame, text="Configuration Files", padding="10")
        file_frame.pack(fill="both", expand=True, pady=10)
        
        list_frame = ttk.Frame(file_frame)
        list_frame.pack(fill="both", expand=True)
        
        scrollbar = ttk.Scrollbar(list_frame)
        scrollbar.pack(side="right", fill="y")
        
        self.file_listbox = tk.Listbox(
            list_frame,
            yscrollcommand=scrollbar.set,
            height=10,
            font=('Courier', 9)
        )
        self.file_listbox.pack(side="left", fill="both", expand=True)
        scrollbar.config(command=self.file_listbox.yview)
        
        btn_frame = ttk.Frame(file_frame)
        btn_frame.pack(pady=10)
        
        ttk.Button(btn_frame, text="➕ Add Files", command=self.add_files).pack(side="left", padx=5)
        ttk.Button(btn_frame, text="🗑️ Clear", command=self.clear_files).pack(side="left", padx=5)
        
        # Settings
        settings_frame = ttk.LabelFrame(frame, text="Audit Settings", padding="10")
        settings_frame.pack(fill="x", pady=10)
        
        ttk.Label(settings_frame, text="Platform:").pack(anchor="w", pady=(0, 5))
        self.platform_var = tk.StringVar(value="auto")
        ttk.Combobox(
            settings_frame,
            textvariable=self.platform_var,
            values=["auto", "nxos", "iosxe", "iosxr"],
            state="readonly",
            width=35
        ).pack(fill="x", pady=(0, 10))
        
        # Start button
        self.start_btn = ttk.Button(
            frame,
            text="▶️ START AUDIT",
            command=self.start_audit,
            style='Start.TButton'
        )
        self.start_btn.pack(pady=20, fill="x", ipady=10)
        
        return frame
    
    def create_right_panel(self, parent):
        """Create right results panel"""
        frame = ttk.Frame(parent)
        
        ttk.Label(frame, text="📊 Audit Results", style='Title.TLabel').pack(pady=10)
        
        self.results = scrolledtext.ScrolledText(
            frame,
            wrap="word",
            font=('Courier', 10),
            bg='#1e1e1e',
            fg='#ffffff',
            insertbackground='white'
        )
        self.results.pack(fill="both", expand=True, pady=(0, 10))
        
        # Configure tags
        self.results.tag_config('header', foreground='#00ff00', font=('Courier', 10, 'bold'))
        self.results.tag_config('success', foreground='#00ff00')
        self.results.tag_config('error', foreground='#ff0000')
        self.results.tag_config('info', foreground='#00bfff')
        self.results.tag_config('warning', foreground='#ffaa00')
        
        # Initial message
        self.log("Welcome to Broccoli Security Auditor!\n", 'header')
        if HAVE_DETECTOR:
            self.log("✅ Enhanced platform detection enabled\n", 'success')
        else:
            self.log("⚠️ Using basic detection (add platform_detector.py for enhancement)\n", 'warning')
        self.log("Add configuration files to begin.\n\n", 'info')
        
        return frame
    
    def add_files(self):
        """Add configuration files"""
        files = filedialog.askopenfilenames(
            title="Select Configuration Files",
            filetypes=[("Text files", "*.txt"), ("Config files", "*.cfg"), ("All files", "*.*")]
        )
        
        if files:
            added = 0
            for file in files:
                if file not in self.files:
                    self.files.append(file)
                    added += 1
            
            self.update_file_list()
            if added > 0:
                self.log(f"Added {added} file(s)\n", 'success')
    
    def clear_files(self):
        """Clear file list"""
        if self.files:
            self.files = []
            self.update_file_list()
            self.log("Cleared file list\n", 'info')
    
    def update_file_list(self):
        """Update file listbox"""
        self.file_listbox.delete(0, tk.END)
        
        if self.files:
            for i, file in enumerate(self.files, 1):
                self.file_listbox.insert(tk.END, f"{i}. {Path(file).name}")
        else:
            self.file_listbox.insert(tk.END, "No files added yet...")
    
    def log(self, message, tag=None):
        """Add message to results"""
        self.results.insert(tk.END, message, tag)
        self.results.see(tk.END)
        self.root.update_idletasks()
    
    def start_audit(self):
        """Start audit process"""
        if self.auditing:
            self.log("⚠️ Audit already in progress!\n", 'warning')
            return
        
        if not self.files:
            messagebox.showwarning("No Files", "Please add configuration files first!")
            return
        
        # Check auditors exist
        project_dir = Path(__file__).parent
        auditors = {
            'nxos': project_dir / 'broccoli_NXOS.py',
            'iosxe': project_dir / 'broccoli_IOSXE.py',
            'iosxr': project_dir / 'broccoli_IOSXR.py'
        }
        
        missing = [name.upper() for name, path in auditors.items() if not path.exists()]
        if missing:
            messagebox.showerror(
                "Missing Auditors",
                f"Missing auditor files:\n\n" + "\n".join(f"• broccoli_{name}.py" for name in missing) +
                f"\n\nPlease ensure all auditor files are in:\n{project_dir}"
            )
            return
        
        # Disable start button
        self.auditing = True
        self.start_btn.config(text="🔄 AUDITING...", state="disabled")
        
        # Clear results
        self.results.delete('1.0', tk.END)
        
        # Start audit thread
        thread = threading.Thread(target=self.run_audit, daemon=True)
        thread.start()
        
        # Start checking queue
        self.check_queue()
    
    def check_queue(self):
        """Check for messages from audit thread"""
        try:
            while True:
                msg_type, message = self.audit_queue.get_nowait()
                
                if msg_type == "DONE":
                    self.auditing = False
                    self.start_btn.config(text="▶️ START AUDIT", state="normal")
                    return
                else:
                    self.log(message, msg_type)
        except queue.Empty:
            pass
        
        if self.auditing:
            self.root.after(100, self.check_queue)
    
    def run_audit(self):
        """Run audit in background thread"""
        try:
            # Header
            self.audit_queue.put(('header', "=" * 80 + "\n"))
            self.audit_queue.put(('header', "BROCCOLI BATCH AUDIT\n"))
            self.audit_queue.put(('header', "=" * 80 + "\n"))
            self.audit_queue.put(('info', f"Files: {len(self.files)}\n"))
            self.audit_queue.put(('info', f"Platform: {self.platform_var.get()}\n"))
            self.audit_queue.put(('info', f"Detection: {'Enhanced' if HAVE_DETECTOR else 'Basic'}\n"))
            self.audit_queue.put(('info', f"Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"))
            self.audit_queue.put(('header', "=" * 80 + "\n\n"))
            
            project_dir = Path(__file__).parent
            success_count = 0
            fail_count = 0
            
            for file_path in self.files:
                filename = Path(file_path).name
                
                self.audit_queue.put(('info', "-" * 80 + "\n"))
                self.audit_queue.put(('info', f"File: {filename}\n"))
                self.audit_queue.put(('info', "-" * 80 + "\n"))
                
                try:
                    # Determine platform
                    platform = self.platform_var.get()
                    
                    if platform == "auto":
                        # Use ENHANCED DETECTOR if available
                        if HAVE_DETECTOR:
                            self.audit_queue.put(('info', "  Using enhanced detector...\n"))
                            
                            try:
                                detected_platform, confidence, details = PlatformDetector.detect_from_file(
                                    file_path,
                                    max_lines=30000,
                                    confidence_threshold=0.60
                                )
                                
                                if detected_platform != 'UNKNOWN':
                                    platform = detected_platform.lower()
                                    
                                    # Show detection details
                                    self.audit_queue.put(('success', f"  ✅ Detected: {platform.upper()}\n"))
                                    self.audit_queue.put(('info', f"  📊 Confidence: {confidence:.1%}\n"))
                                    
                                    # Show scores
                                    scores = details.get('scores', {})
                                    self.audit_queue.put(('info', f"  Scores: NXOS={scores.get('NXOS', 0)} "))
                                    self.audit_queue.put(('info', f"IOSXE={scores.get('IOSXE', 0)} "))
                                    self.audit_queue.put(('info', f"IOSXR={scores.get('IOSXR', 0)}\n"))
                                    
                                    # Show top reason
                                    reasons = details.get('reasons', [])
                                    if reasons:
                                        top_reason = reasons[0]
                                        if len(top_reason) >= 4:
                                            desc = top_reason[3] if len(top_reason) > 3 else top_reason[0]
                                            weight = top_reason[2]
                                            self.audit_queue.put(('info', f"  Top signal: {desc} (weight: {weight})\n"))
                                else:
                                    self.audit_queue.put(('warning', f"  ⚠️ Could not detect (confidence too low)\n"))
                                    self.audit_queue.put(('info', f"  Confidence: {confidence:.1%}\n"))
                                    platform = None
                            
                            except Exception as e:
                                self.audit_queue.put(('warning', f"  ⚠️ Enhanced detection error: {e}\n"))
                                platform = None
                        
                        else:
                            # Basic fallback detection
                            self.audit_queue.put(('warning', "  Using basic detection (platform_detector.py not found)...\n"))
                            
                            try:
                                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                                    content = f.read(5000).lower()
                                
                                if 'nx-os' in content or 'nexus' in content or 'feature' in content:
                                    platform = 'nxos'
                                elif 'ios-xr' in content or 'RP/0' in content or 'route-policy' in content:
                                    platform = 'iosxr'
                                elif 'ios' in content or 'cisco' in content:
                                    platform = 'iosxe'
                                else:
                                    platform = None
                                
                                if platform:
                                    self.audit_queue.put(('info', f"  Detected: {platform.upper()} (basic)\n"))
                                else:
                                    self.audit_queue.put(('warning', f"  Could not detect platform\n"))
                            
                            except Exception as e:
                                self.audit_queue.put(('warning', f"  Detection error: {e}\n"))
                                platform = None
                    
                    # Run auditor
                    audited = False
                    
                    if platform:
                        # Run specific platform
                        auditor_map = {
                            'nxos': 'broccoli_NXOS.py',
                            'iosxe': 'broccoli_IOSXE.py',
                            'iosxr': 'broccoli_IOSXR.py'
                        }
                        
                        auditor_file = project_dir / auditor_map[platform]
                        
                        self.audit_queue.put(('info', f"  Running {platform.upper()} auditor...\n"))
                        
                        result = subprocess.run(
                            [sys.executable, str(auditor_file), file_path],
                            capture_output=True,
                            text=True,
                            timeout=120,
                            cwd=str(project_dir)
                        )
                        
                        if result.returncode == 0:
                            # Parse output for key info
                            for line in result.stdout.split('\n'):
                                if 'Compliance:' in line:
                                    self.audit_queue.put(('info', f"  📊 {line.strip()}\n"))
                                elif 'Excel:' in line or 'Saved:' in line:
                                    self.audit_queue.put(('info', f"  💾 {line.strip()}\n"))
                            
                            self.audit_queue.put(('success', f"  ✅ Success\n"))
                            audited = True
                            success_count += 1
                        else:
                            self.audit_queue.put(('error', f"  ❌ Auditor failed\n"))
                            if result.stderr:
                                for err_line in result.stderr.split('\n')[:3]:
                                    if err_line.strip():
                                        self.audit_queue.put(('error', f"     {err_line.strip()}\n"))
                    
                    if not audited:
                        # Try all platforms
                        self.audit_queue.put(('info', f"  Trying all platforms...\n"))
                        
                        for plat_name, auditor_name in [('NXOS', 'broccoli_NXOS.py'),
                                                         ('IOSXE', 'broccoli_IOSXE.py'),
                                                         ('IOSXR', 'broccoli_IOSXR.py')]:
                            auditor_file = project_dir / auditor_name
                            
                            result = subprocess.run(
                                [sys.executable, str(auditor_file), file_path],
                                capture_output=True,
                                text=True,
                                timeout=120,
                                cwd=str(project_dir)
                            )
                            
                            if result.returncode == 0:
                                self.audit_queue.put(('success', f"  ✅ Success with {plat_name}\n"))
                                
                                for line in result.stdout.split('\n'):
                                    if 'Compliance:' in line or 'Excel:' in line:
                                        self.audit_queue.put(('info', f"     {line.strip()}\n"))
                                
                                audited = True
                                success_count += 1
                                break
                        
                        if not audited:
                            self.audit_queue.put(('error', f"  ❌ Failed with all platforms\n"))
                            fail_count += 1
                    
                except subprocess.TimeoutExpired:
                    self.audit_queue.put(('error', f"  ❌ Timeout (>120s)\n"))
                    fail_count += 1
                except Exception as e:
                    self.audit_queue.put(('error', f"  ❌ Error: {str(e)}\n"))
                    fail_count += 1
                
                self.audit_queue.put(('info', "\n"))
            
            # Summary
            self.audit_queue.put(('header', "=" * 80 + "\n"))
            self.audit_queue.put(('header', "AUDIT COMPLETE\n"))
            self.audit_queue.put(('header', "=" * 80 + "\n"))
            self.audit_queue.put(('info', f"Total Files:  {len(self.files)}\n"))
            self.audit_queue.put(('success', f"Successful:   {success_count}\n"))
            if fail_count > 0:
                self.audit_queue.put(('error', f"Failed:       {fail_count}\n"))
            else:
                self.audit_queue.put(('info', f"Failed:       {fail_count}\n"))
            self.audit_queue.put(('info', f"Finished:     {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"))
            self.audit_queue.put(('header', "=" * 80 + "\n\n"))
            
            # Check reports
            reports_dir = project_dir / 'reports'
            if reports_dir.exists():
                excel_files = sorted(reports_dir.glob('*.xlsx'), key=lambda x: x.stat().st_mtime, reverse=True)[:5]
                if excel_files:
                    self.audit_queue.put(('info', "Reports saved in 'reports' folder:\n"))
                    for excel_file in excel_files:
                        self.audit_queue.put(('info', f"   • {excel_file.name}\n"))
            
        except Exception as e:
            self.audit_queue.put(('error', f"\n❌ Critical Error: {str(e)}\n"))
            import traceback
            self.audit_queue.put(('error', traceback.format_exc() + "\n"))
        
        finally:
            self.audit_queue.put(('DONE', None))
    
    def run(self):
        """Start the GUI"""
        self.root.mainloop()


def main():
    """Main entry point"""
    print("Starting Broccoli GUI...")
    print(f"Python: {sys.version}")
    
    if HAVE_DETECTOR:
        print("✅ Enhanced platform detector loaded")
    else:
        print("⚠️ platform_detector.py not found - using basic detection")
        print("   Place platform_detector.py in the same folder for enhanced detection")
    
    try:
        app = BroccoliGUI()
        app.run()
    except KeyboardInterrupt:
        print("\nGoodbye!")
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ Fatal Error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
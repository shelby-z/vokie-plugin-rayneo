$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName WindowsBase
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes

Add-Type -ReferencedAssemblies WindowsBase, UIAutomationClient, UIAutomationTypes -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows;
using System.Windows.Automation;

public static class DesktopWindowCycler {
  private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

  [DllImport("user32.dll")]
  private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

  [DllImport("user32.dll")]
  private static extern bool IsWindowVisible(IntPtr hWnd);

  [DllImport("user32.dll")]
  private static extern bool IsWindow(IntPtr hWnd);

  [DllImport("user32.dll")]
  private static extern bool IsIconic(IntPtr hWnd);

  [DllImport("user32.dll")]
  private static extern IntPtr GetForegroundWindow();

  [DllImport("user32.dll")]
  private static extern IntPtr GetShellWindow();

  [DllImport("user32.dll")]
  private static extern IntPtr GetWindow(IntPtr hWnd, uint uCmd);

  [DllImport("user32.dll", CharSet = CharSet.Unicode)]
  private static extern int GetWindowText(IntPtr hWnd, StringBuilder text, int count);

  [DllImport("user32.dll")]
  private static extern int GetWindowTextLength(IntPtr hWnd);

  [DllImport("user32.dll", CharSet = CharSet.Unicode)]
  private static extern int GetClassName(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

  [DllImport("user32.dll")]
  private static extern int GetWindowLong(IntPtr hWnd, int nIndex);

  [DllImport("user32.dll")]
  private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

  [DllImport("kernel32.dll")]
  private static extern uint GetCurrentThreadId();

  [DllImport("user32.dll")]
  private static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);

  [DllImport("user32.dll")]
  private static extern bool SetForegroundWindow(IntPtr hWnd);

  [DllImport("user32.dll")]
  private static extern bool BringWindowToTop(IntPtr hWnd);

  [DllImport("user32.dll")]
  private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

  [DllImport("user32.dll")]
  private static extern void keybd_event(byte bVk, byte bScan, uint dwFlags, UIntPtr dwExtraInfo);

  private const byte VK_MENU = 0x12;
  private const uint KEYEVENTF_EXTENDEDKEY = 0x0001;
  private const uint KEYEVENTF_KEYUP = 0x0002;

  [DllImport("dwmapi.dll")]
  private static extern int DwmGetWindowAttribute(IntPtr hwnd, int dwAttribute, out int pvAttribute, int cbAttribute);

  private const int GWL_EXSTYLE = -20;
  private const int WS_EX_TOOLWINDOW = 0x00000080;
  private const int WS_EX_APPWINDOW = 0x00040000;
  private const int WS_EX_NOACTIVATE = 0x08000000;
  private const uint GW_OWNER = 4;
  private const int DWMWA_CLOAKED = 14;
  private const int SW_RESTORE = 9;
  private const int SW_SHOW = 5;

  private class WinEntry {
    public IntPtr Hwnd;
    public string Title;
    public string ProcessName;
    public string ShortLabel;
  }

  private static List<WinEntry> _cycleList = new List<WinEntry>();
  private static int _cycleIdx = -1;
  private static long _lastCycleTicks = 0;

  private static string EscapeJson(string s) {
    if (string.IsNullOrEmpty(s)) return "";
    var sb = new StringBuilder(s.Length + 8);
    foreach (char c in s) {
      if (c == '\\') sb.Append("\\\\");
      else if (c == '"') sb.Append("\\\"");
      else if (c == '\n') sb.Append(" ");
      else if (c == '\r') continue;
      else if (c < 0x20) continue;
      else sb.Append(c);
    }
    return sb.ToString().Trim();
  }

  private static bool IsCloaked(IntPtr hwnd) {
    int cloaked = 0;
    int hr = DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED, out cloaked, sizeof(int));
    return hr == 0 && cloaked != 0;
  }

  private static string GetFriendlyLabel(string procName, string title) {
    string p = (procName ?? "").ToLowerInvariant();
    if (p == "weixin" || p == "wechat") return "微信";
    if (p == "wxwork") return "企业微信";
    if (p == "feishu" || p == "lark") return "飞书";
    if (p == "chrome") return "Chrome";
    if (p == "msedge") return "Edge";
    if (p == "antigravity") return "Antigravity";
    if (p == "orca") return "Orca";
    if (p == "chatgpt") return "ChatGPT";
    if (p == "code") return "VS Code";
    if (p == "cursor") return "Cursor";
    if (p == "windowsterminal" || p == "powershell" || p == "pwsh" || p == "cmd") return "终端";
    if (p == "winword") return "Word";
    if (p == "excel") return "Excel";
    if (p == "powerpnt") return "PPT";
    if (p == "wps") return "WPS";
    if (p == "notepad") return "记事本";

    string clean = (title ?? "").Trim();
    if (clean.Length > 14) clean = clean.Substring(0, 14);
    return string.IsNullOrEmpty(clean) ? (procName ?? "窗口") : clean;
  }

  private static List<WinEntry> EnumAltTabWindows() {
    var result = new List<WinEntry>();
    IntPtr shellWin = GetShellWindow();

    EnumWindows((hwnd, lParam) => {
      if (hwnd == shellWin) return true;
      if (!IsWindowVisible(hwnd)) return true;
      if (IsCloaked(hwnd)) return true;

      int ex = GetWindowLong(hwnd, GWL_EXSTYLE);
      if ((ex & WS_EX_TOOLWINDOW) != 0) return true;
      if ((ex & WS_EX_NOACTIVATE) != 0) return true;
      if (GetWindow(hwnd, GW_OWNER) != IntPtr.Zero && (ex & WS_EX_APPWINDOW) == 0) return true;

      int len = GetWindowTextLength(hwnd);
      if (len <= 0) return true;
      var sbTitle = new StringBuilder(len + 1);
      GetWindowText(hwnd, sbTitle, sbTitle.Capacity);
      string title = sbTitle.ToString().Trim();
      if (string.IsNullOrEmpty(title)) return true;

      var sbClass = new StringBuilder(128);
      GetClassName(hwnd, sbClass, sbClass.Capacity);
      string cls = sbClass.ToString();
      if (cls == "Progman" || cls == "WorkerW" || cls == "Shell_TrayWnd" ||
          cls == "Windows.UI.Core.CoreWindow" || cls == "ApplicationFrameWindow" && title == "Program Manager") {
        return true;
      }

      string procName = "";
      try {
        uint pid;
        GetWindowThreadProcessId(hwnd, out pid);
        using (var proc = Process.GetProcessById((int)pid)) {
          procName = proc.ProcessName ?? "";
        }
      } catch {}

      // Skip Vokie's own floating bar / main window so voice cycling stays on target work apps
      string pl = procName.ToLowerInvariant();
      if (pl == "vokie" || pl == "textinputhost" || pl == "searchhost" || pl == "shellexperiencehost") {
        return true;
      }

      result.Add(new WinEntry {
        Hwnd = hwnd,
        Title = title,
        ProcessName = procName,
        ShortLabel = GetFriendlyLabel(procName, title)
      });
      return true;
    }, IntPtr.Zero);

    return result;
  }

  private static bool ActivateWindow(IntPtr target) {
    if (!IsWindow(target)) return false;
    IntPtr fg = GetForegroundWindow();
    uint pid1, pid2;
    uint curTid = GetCurrentThreadId();
    uint fgTid = fg != IntPtr.Zero ? GetWindowThreadProcessId(fg, out pid1) : 0;
    uint tgtTid = GetWindowThreadProcessId(target, out pid2);

    bool attachedFg = false;
    bool attachedTgt = false;
    try {
      if (fgTid != 0 && fgTid != curTid) attachedFg = AttachThreadInput(curTid, fgTid, true);
      if (tgtTid != 0 && tgtTid != curTid && tgtTid != fgTid) attachedTgt = AttachThreadInput(curTid, tgtTid, true);

      if (IsIconic(target)) {
        ShowWindow(target, SW_RESTORE);
      } else {
        ShowWindow(target, SW_SHOW);
      }
      BringWindowToTop(target);
      bool ok = SetForegroundWindow(target);
      if (!ok || GetForegroundWindow() != target) {
        // Fallback Alt tap to satisfy Windows foreground lock
        keybd_event(VK_MENU, 0, KEYEVENTF_EXTENDEDKEY, UIntPtr.Zero);
        keybd_event(VK_MENU, 0, KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP, UIntPtr.Zero);
        BringWindowToTop(target);
        ok = SetForegroundWindow(target);
      }
      return ok;
    } finally {
      if (attachedTgt) AttachThreadInput(curTid, tgtTid, false);
      if (attachedFg) AttachThreadInput(curTid, fgTid, false);
    }
  }

  private static void TryFocusPrimaryInput(IntPtr hwnd) {
    try {
      Thread.Sleep(45);
      // If focus is already on an editable control inside the target window, keep it!
      var curFocus = AutomationElement.FocusedElement;
      if (curFocus != null) {
        var ct = curFocus.Current.ControlType;
        if (ct == ControlType.Edit) return;
      }

      var root = AutomationElement.FromHandle(hwnd);
      if (root == null) return;

      // Fast bounded search (<= 220ms) for the bottom-most visible editable Edit box (typical chat/prompt composer)
      var sw = Stopwatch.StartNew();
      var walker = TreeWalker.ControlViewWalker;
      var stack = new Stack<AutomationElement>();
      stack.Push(root);
      AutomationElement best = null;
      double bestBottom = -1;
      int visited = 0;

      while (stack.Count > 0 && visited < 600 && sw.ElapsedMilliseconds < 220) {
        var node = stack.Pop();
        visited++;
        ControlType ct = null;
        bool offscreen = false;
        bool enabled = true;
        bool focusable = false;
        Rect rect = Rect.Empty;
        try {
          var c = node.Current;
          ct = c.ControlType;
          offscreen = c.IsOffscreen;
          enabled = c.IsEnabled;
          focusable = c.IsKeyboardFocusable;
          rect = c.BoundingRectangle;
        } catch {
          continue;
        }

        if (offscreen && node != root) continue;
        if (ct == ControlType.Edit && enabled && focusable && !rect.IsEmpty && rect.Width >= 60 && rect.Height >= 18) {
          bool ro = false;
          try {
            object vpObj;
            if (node.TryGetCurrentPattern(ValuePattern.Pattern, out vpObj)) {
              ro = ((ValuePattern)vpObj).Current.IsReadOnly;
            }
          } catch {}
          if (!ro && rect.Bottom > bestBottom) {
            bestBottom = rect.Bottom;
            best = node;
          }
          continue;
        }

        if (ct == ControlType.Button || ct == ControlType.Text || ct == ControlType.Image ||
            ct == ControlType.ScrollBar || ct == ControlType.MenuItem || ct == ControlType.CheckBox) {
          continue;
        }

        try {
          var child = walker.GetFirstChild(node);
          int count = 0;
          while (child != null && count < 45 && sw.ElapsedMilliseconds < 220) {
            stack.Push(child);
            count++;
            child = walker.GetNextSibling(child);
          }
        } catch {}
      }

      if (best != null) {
        try { best.SetFocus(); } catch {}
      }
    } catch {}
  }

  public static string ListWindowsFull() {
    var wins = EnumAltTabWindows();
    IntPtr fg = GetForegroundWindow();
    int activeIdx = 0;
    for (int i = 0; i < wins.Count; i++) {
      if (wins[i].Hwnd == fg) {
        activeIdx = i;
        break;
      }
    }
    var sb = new StringBuilder("[");
    for (int i = 0; i < wins.Count; i++) {
      if (i > 0) sb.Append(",");
      sb.Append("{\"hwnd\":\"")
        .Append(wins[i].Hwnd.ToInt64())
        .Append("\",\"label\":\"")
        .Append(EscapeJson(wins[i].ShortLabel))
        .Append("\"}");
    }
    sb.Append("]");
    return "{\"ok\":true,\"activeIndex\":" + activeIdx + ",\"total\":" + wins.Count + ",\"windows\":" + sb.ToString() + "}";
  }

  public static string ActivateByHandle(string hwndStr) {
    var sw = Stopwatch.StartNew();
    long raw;
    if (!long.TryParse((hwndStr ?? "").Trim(), out raw) || raw == 0) {
      return "{\"ok\":false,\"reason\":\"invalid_hwnd\"}";
    }
    IntPtr hwnd = new IntPtr(raw);
    if (!IsWindow(hwnd)) {
      return "{\"ok\":false,\"reason\":\"window_closed\"}";
    }
    ActivateWindow(hwnd);
    TryFocusPrimaryInput(hwnd);
    string procName = "";
    try {
      uint pid;
      GetWindowThreadProcessId(hwnd, out pid);
      using (var proc = Process.GetProcessById((int)pid)) {
        procName = proc.ProcessName ?? "";
      }
    } catch {}
    int len = GetWindowTextLength(hwnd);
    string title = "";
    if (len > 0) {
      var sbTitle = new StringBuilder(len + 1);
      GetWindowText(hwnd, sbTitle, sbTitle.Capacity);
      title = sbTitle.ToString().Trim();
    }
    string label = GetFriendlyLabel(procName, title);
    return "{\"ok\":true,\"hwnd\":\"" + raw + "\",\"label\":\"" + EscapeJson(label) + "\",\"ms\":" + sw.ElapsedMilliseconds + "}";
  }

  public static string ListWindows() {
    var wins = EnumAltTabWindows();
    var sb = new StringBuilder("[");
    for (int i = 0; i < wins.Count; i++) {
      if (i > 0) sb.Append(",");
      sb.Append("\"").Append(EscapeJson(wins[i].ShortLabel)).Append("\"");
    }
    sb.Append("]");
    return "{\"ok\":true,\"total\":" + wins.Count + ",\"windows\":" + sb.ToString() + "}";
  }

  public static string Cycle(int delta) {
    var sw = Stopwatch.StartNew();
    long nowTicks = DateTime.UtcNow.Ticks;
    bool keepSession = _cycleList.Count > 0 &&
      (nowTicks - _lastCycleTicks) < TimeSpan.FromSeconds(5).Ticks;

    if (!keepSession) {
      _cycleList = EnumAltTabWindows();
      _cycleIdx = 0;
      IntPtr fg = GetForegroundWindow();
      for (int i = 0; i < _cycleList.Count; i++) {
        if (_cycleList[i].Hwnd == fg) {
          _cycleIdx = i;
          break;
        }
      }
    }

    int total = _cycleList.Count;
    if (total == 0) {
      return "{\"ok\":false,\"reason\":\"no_windows\",\"total\":0,\"ms\":" + sw.ElapsedMilliseconds + "}";
    }

    int step = delta >= 0 ? 1 : -1;
    int nextIdx = (_cycleIdx + step + total) % total;

    // Skip closed windows if any vanished during the 5s window
    int tries = 0;
    while (tries < total && !IsWindow(_cycleList[nextIdx].Hwnd)) {
      nextIdx = (nextIdx + step + total) % total;
      tries++;
    }
    if (tries >= total) {
      _cycleList.Clear();
      return "{\"ok\":false,\"reason\":\"no_windows\",\"total\":0,\"ms\":" + sw.ElapsedMilliseconds + "}";
    }

    var target = _cycleList[nextIdx];
    ActivateWindow(target.Hwnd);
    TryFocusPrimaryInput(target.Hwnd);
    _cycleIdx = nextIdx;
    _lastCycleTicks = DateTime.UtcNow.Ticks;

    return "{\"ok\":true,\"index\":" + (nextIdx + 1) + ",\"total\":" + total + ",\"ms\":" + sw.ElapsedMilliseconds + ",\"label\":\"" + EscapeJson(target.ShortLabel) + "\",\"app\":\"" + EscapeJson(target.Title) + "\"}";
  }
}
'@

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$reader = New-Object System.IO.StreamReader([Console]::OpenStandardInput(), [System.Text.Encoding]::UTF8)
[Console]::WriteLine('{"ready":true}')
[Console]::Out.Flush()

while ($true) {
  $line = $reader.ReadLine()
  if ($null -eq $line) { break }
  $trimmed = $line.Trim()
  if ($trimmed -eq 'QUIT') { break }
  if ($trimmed -eq 'LIST') {
    [Console]::WriteLine([DesktopWindowCycler]::ListWindows())
    [Console]::Out.Flush()
    continue
  }
  if ($trimmed -eq 'LIST_FULL') {
    [Console]::WriteLine([DesktopWindowCycler]::ListWindowsFull())
    [Console]::Out.Flush()
    continue
  }
  if ($trimmed.StartsWith('ACTIVATE ')) {
    $hwndArg = $trimmed.Substring(9).Trim()
    try {
      [Console]::WriteLine([DesktopWindowCycler]::ActivateByHandle($hwndArg))
    } catch {
      [Console]::WriteLine('{"ok":false,"reason":"exception"}')
    }
    [Console]::Out.Flush()
    continue
  }
  $delta = 1
  if ($trimmed -eq '-1') { $delta = -1 }
  try {
    $res = [DesktopWindowCycler]::Cycle($delta)
    [Console]::WriteLine($res)
  } catch {
    [Console]::WriteLine('{"ok":false,"reason":"exception"}')
  }
  [Console]::Out.Flush()
}

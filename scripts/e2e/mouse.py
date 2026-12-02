# 鼠标事件记录器（input.sh 在 xterm 里运行）：开启 xterm 鼠标上报（SGR 1006 + 按键拖动 1002），
# 把收到的每个事件按 “按钮;列;行;M/m” 写入文件；收到 q 退出。用来验证远端真实收到的鼠标事件。
import os, re, sys, termios, tty

fd = sys.stdin.fileno()
old = termios.tcgetattr(fd)
tty.setraw(fd)
sys.stdout.write('\x1b[?1000h\x1b[?1002h\x1b[?1006h')
sys.stdout.flush()
out = open(sys.argv[1], 'w')
buf = ''
try:
    while True:
        buf += os.read(fd, 256).decode(errors='replace')
        if 'q' in buf:
            break
        for m in re.finditer(r'\x1b\[<(\d+);(\d+);(\d+)([Mm])', buf):
            out.write(f'{m.group(1)};{m.group(2)};{m.group(3)};{m.group(4)}\n')
        out.flush()
        buf = buf[buf.rfind('\x1b'):] if re.search(r'\x1b\[<[\d;]*$', buf) else ''
finally:
    sys.stdout.write('\x1b[?1006l\x1b[?1002l\x1b[?1000l')
    sys.stdout.flush()
    termios.tcsetattr(fd, termios.TCSADRAIN, old)

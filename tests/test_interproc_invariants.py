# -*- coding: utf-8 -*-
"""跨函数长度不变量传播（验证报告优化优先级"扩展跨函数不变量传播"）。

基线事实（实现前校准）：value_flow 对未跟踪字段回退类型宽度上界（0..2^32-1），
因此入口约束 ≤64 经队列传到派发点后仍按 4G 上界参与判定，产生两类问题：
1. 容量介于真实界与类型宽度之间的目标被误报（app.c:104 形态：容量 64 的源
   配上界 79）；
2. 传播界本身可判定时无法区分"未知"与"有界"。

验收口径（docs/spacecraft_completion_20261105/report.md §10）：
- 识别入口长度约束经队列传播：不变量 ≤64 使修复参考版 app.c:104 源拷贝可证明
  安全（误报消除），原始版不变量 ≤192 时该告警保留（真阳性不丢）；
- 直接非法注入正例保留；
- 无 push 摘要的队列不得凭空给出区间（回退类型宽度，不发明更窄的界）。
"""
import shutil
import textwrap
from pathlib import Path

import pytest

from test_detector_regressions import scan

try:
    import tree_sitter_c  # noqa: F401
except ImportError:  # pragma: no cover
    pytest.skip('tree_sitter_c 未安装，跳过语法级分析测试', allow_module_level=True)

QUEUE = textwrap.dedent("""
    #include <stdbool.h>
    #include <string.h>
    #define COMMAND_CAPACITY 64u
    typedef struct { unsigned opcode; unsigned length; unsigned char payload[COMMAND_CAPACITY]; } Command;
    typedef struct { Command items[8]; unsigned count; } CommandQueue;
    typedef struct { Command items[8]; unsigned count; } CommandQueue2;
    static unsigned short read_be16(const unsigned char *p) {
        return (unsigned short)((p[0] << 8) | p[1]);
    }
    static bool queue_push(CommandQueue *q, const Command *c) {
        if (q->count >= 8u) return false;
        q->items[q->count] = *c;
        q->count++;
        return true;
    }
    static bool queue_pop(CommandQueue *q, Command *out) {
        if (q->count == 0u) return false;
        q->count--;
        *out = q->items[q->count];
        return true;
    }
    static bool queue_pop2(CommandQueue2 *q, Command *out) {
        if (q->count == 0u) return false;
        q->count--;
        *out = q->items[q->count];
        return true;
    }
""")

DECODE = """
static bool packet_decode(const unsigned char *frame, unsigned size, Command *command) {
    if (!frame || !command || size < 8u) return false;
    unsigned length = read_be16(frame + 4u);
    if (length > {cap}u) return false;
    command->opcode = read_be16(frame);
    command->length = length;
    memcpy(command->payload, frame + 6u, length);
    return true;
}
static bool link_receive(CommandQueue *q, const unsigned char *frame, unsigned size) {
    Command command = {0};
    if (!packet_decode(frame, size, &command)) return false;
    return queue_push(q, &command);
}
"""

DISPATCH_LABEL = """
void dispatch(CommandQueue *q) {{
    char label[{cap}];
    Command command;
    while (queue_pop(q, &command)) {{
        memcpy(label, command.payload, command.length);
    }}
}}
"""

DISPATCH_GUARDED = """
void dispatch(CommandQueue *q) {
    char label[16];
    Command command;
    while (queue_pop(q, &command)) {
        if (command.length < sizeof(label)) {
            memcpy(label, command.payload, command.length);
            label[command.length] = '\\0';
        }
    }
}
"""

DIRECT_INJECT = """
void rogue(Command *command) {
    char label[16];
    command->length = 200u;
    memcpy(label, command->payload, command->length);
}
"""

ORPHAN_DISPATCH = """
void dispatch_other(CommandQueue2 *q) {
    char label[100];
    Command command;
    while (queue_pop2(q, &command)) {
        memcpy(label, command.payload, command.length);
    }
}
"""

OVERFLOW_RULES = {'MISRA C:2012 21.17', 'CERT C STR31-C'}


def _source(decode_cap, dispatch):
    return QUEUE + DECODE.replace('{cap}', f'{decode_cap}u') + dispatch


def test_propagated_bound_within_capacity_silences(tmp_path):
    """核心收益：入口约束 ≤64 经队列传播，容量 100 的目标不再按类型宽度误报。"""
    alerts = scan(tmp_path, _source(64, DISPATCH_LABEL.format(cap=100)))
    assert not any(a.rule_id in OVERFLOW_RULES for a in alerts)


def test_propagated_bound_exceeding_capacity_still_alerts(tmp_path):
    """传播界 64 超出目标容量 16 且无本地护栏 → 仍是可判定告警。"""
    alerts = scan(tmp_path, _source(64, DISPATCH_LABEL.format(cap=16)))
    assert any(a.rule_id in OVERFLOW_RULES for a in alerts)


def test_loose_entry_bound_exceeding_capacity_alerts(tmp_path):
    """入口护栏 192 传播后超出目标容量 100 → 告警，而非笼统放行。"""
    alerts = scan(tmp_path, _source(192, DISPATCH_LABEL.format(cap=100)))
    assert any(a.rule_id in OVERFLOW_RULES for a in alerts)


def test_guarded_dispatch_stays_silent(tmp_path):
    """真实入口反例（app.c:104 形态）：传播界 + 本地护栏 → 不告警。"""
    alerts = scan(tmp_path, _source(64, DISPATCH_GUARDED))
    assert not any(a.rule_id in OVERFLOW_RULES for a in alerts)


def test_direct_injection_still_detected(tmp_path):
    """直接非法注入正例：未经过入口校验的拷贝仍须告警。"""
    alerts = scan(tmp_path, QUEUE + DIRECT_INJECT)
    assert any(a.rule_id in OVERFLOW_RULES for a in alerts)


def test_orphan_queue_falls_back_to_type_width(tmp_path):
    """无 push 摘要的队列：回退类型宽度（不发明更窄的界）→ 容量 100 仍告警。"""
    alerts = scan(tmp_path, QUEUE + DECODE.replace('{cap}', '64u') + ORPHAN_DISPATCH)
    assert any(a.rule_id in OVERFLOW_RULES for a in alerts)


def test_mixed_push_sites_poison_invariant(tmp_path):
    """对抗场景：一个无界 push 使整字段不变量退化为未知，下游告警不得被静默。"""
    mixed = QUEUE + """
    static bool decode_loose(const unsigned char *frame, unsigned size, Command *command) {
        if (!frame || size < 8u) return false;
        command->length = read_be16(frame + 4u);
        return true;
    }
    static bool ingest_loose(CommandQueue *q, const unsigned char *frame, unsigned size) {
        Command c = {0};
        if (!decode_loose(frame, size, &c)) return false;
        return queue_push(q, &c);
    }
    """ + DECODE.replace('{cap}', '64u') + DISPATCH_LABEL.format(cap=100)
    alerts = scan(tmp_path, mixed)
    assert any(a.rule_id in OVERFLOW_RULES for a in alerts)


REAL_DIR = Path(__file__).resolve().parents[1] / 'examples' / 'spacecraft_local' / '01_earth_observer'


def _scan_tree(tmp_path, mutate=None):
    root = tmp_path / 'proj'
    shutil.copytree(REAL_DIR, root)
    if mutate:
        for p in root.rglob('*.c'):
            p.write_text(mutate(p.read_text(encoding='utf-8')), encoding='utf-8')
    from ecdet.l3_analysis.engine import AnalysisTarget, BuiltinEngine
    files = sorted(q.relative_to(root) for q in root.rglob('*') if q.suffix in {'.c', '.h'})
    engine = BuiltinEngine()
    return engine.run(AnalysisTarget(root, files), {r.rule_id for r in engine.rules()})


def _overflow_at(alerts, name, line):
    return [a for a in alerts if a.rule_id in OVERFLOW_RULES
            and a.location.path.replace('\\', '/').endswith(name)
            and a.location.line == line]


def test_real_original_keeps_true_positives(tmp_path):
    """原始样例（B01 未修复，入口界 192）：packet.c:20 与 app.c:104 均为真阳性，不消失。"""
    alerts = _scan_tree(tmp_path)
    assert _overflow_at(alerts, 'packet.c', 20)
    assert _overflow_at(alerts, 'app.c', 104)


def test_real_fixed_reference_app104_clean(tmp_path):
    """修复参考版（入口界 64 经队列传播）：app.c:104 源拷贝可证明安全，误报消除；
    无关真阳性（camera.c:18）不受影响。"""
    alerts = _scan_tree(tmp_path, mutate=lambda s: s.replace('length > 192u', 'length > COMMAND_CAPACITY'))
    assert not _overflow_at(alerts, 'app.c', 104)
    assert not _overflow_at(alerts, 'packet.c', 20)
    assert _overflow_at(alerts, 'camera.c', 18)

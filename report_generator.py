"""
HTML 测试报告生成器
"""

import os
from datetime import datetime
from test_runner import TestResult, TestStatus


class ReportGenerator:
    """生成 HTML 格式的测试报告"""

    def generate(self, result: TestResult, output_dir: str = "./reports") -> str:
        """
        生成 HTML 测试报告

        Args:
            result: TestResult 测试结果
            output_dir: 报告输出目录

        Returns:
            生成的报告文件路径
        """
        os.makedirs(output_dir, exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"diag_report_{timestamp}.html"
        filepath = os.path.join(output_dir, filename)

        html = self._build_html(result)

        with open(filepath, "w", encoding="utf-8") as f:
            f.write(html)

        return filepath

    def _build_html(self, result: TestResult) -> str:
        start_str = datetime.fromtimestamp(result.start_time).strftime(
            "%Y-%m-%d %H:%M:%S") if result.start_time else "-"
        end_str = datetime.fromtimestamp(result.end_time).strftime(
            "%Y-%m-%d %H:%M:%S") if result.end_time else "-"

        status_class = "success" if result.success else "failure"
        overall = "ALL PASSED" if result.success else "HAS FAILURES"
        
        # 测试报告标题
        report_title = result.test_title if result.test_title else "诊断测试报告"

        # 顶部概览：测试场景 + 先决条件
        overview_blocks = ""
        if result.test_description:
            scenario_html = self._escape(result.test_description).replace("\n", "<br>")
            overview_blocks += f"""
        <div class="overview-section">
            <h3>测试场景</h3>
            <p>{scenario_html}</p>
        </div>"""
        if result.preconditions:
            preconditions_items = "".join(
                f"<li>{self._escape(p)}</li>" for p in result.preconditions
            )
            overview_blocks += f"""
        <div class="overview-section">
            <h3>先决条件</h3>
            <ul>{preconditions_items}</ul>
        </div>"""

        overview_html = ""
        if overview_blocks:
            overview_html = f"""
    <div class="overview">{overview_blocks}
    </div>"""

        rows = ""
        for i, case in enumerate(result.cases, 1):
            css_cls = {
                TestStatus.PASS: "pass",
                TestStatus.FAIL: "fail",
                TestStatus.ERROR: "error",
                TestStatus.SKIP: "skip",
            }[case.status]

            detail_text = case.detail
            if case.error_msg:
                detail_text += f"\n错误: {case.error_msg}" if detail_text else case.error_msg
            detail_html = self._escape(detail_text).replace("\n", "<br>")

            rows += f"""
            <tr class="{css_cls}">
                <td>{i}</td>
                <td>{self._escape(case.name)}</td>
                <td>{self._escape(case.description)}</td>
                <td class="status">{case.status.value}</td>
                <td>{case.duration:.2f}s</td>
                <td class="detail">{detail_html}</td>
            </tr>"""

        return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<title>{report_title} - {start_str}</title>
<style>
    * {{ margin: 0; padding: 0; box-sizing: border-box; }}
    body {{ font-family: "Microsoft YaHei", Arial, sans-serif; background: #f5f5f5; padding: 20px; }}
    .container {{ max-width: 1200px; margin: 0 auto; background: #fff; border-radius: 8px;
                  box-shadow: 0 2px 8px rgba(0,0,0,0.1); overflow: hidden; }}
    .header {{ padding: 24px 32px; color: #fff; }}
    .header.success {{ background: linear-gradient(135deg, #28a745, #20c997); }}
    .header.failure {{ background: linear-gradient(135deg, #dc3545, #e74c3c); }}
    .header h1 {{ font-size: 24px; margin-bottom: 8px; }}
    .header p {{ font-size: 14px; opacity: 0.9; }}
    .summary {{ display: flex; gap: 16px; padding: 20px 32px; background: #fafafa;
                border-bottom: 1px solid #eee; flex-wrap: wrap; }}
    .summary-card {{ padding: 12px 20px; border-radius: 6px; min-width: 120px; text-align: center; }}
    .summary-card .label {{ font-size: 12px; color: #666; margin-bottom: 4px; }}
    .summary-card .value {{ font-size: 24px; font-weight: bold; }}
    .card-total {{ background: #e8f4fd; color: #1976d2; }}
    .card-pass {{ background: #e8f5e9; color: #2e7d32; }}
    .card-fail {{ background: #fce4ec; color: #c62828; }}
    .card-error {{ background: #fff3e0; color: #e65100; }}
    .card-skip {{ background: #f3e5f5; color: #7b1fa2; }}
    .card-time {{ background: #e0f2f1; color: #00695c; }}
    .overview {{ padding: 20px 32px; background: #fffde7; border-bottom: 1px solid #eee; }}
    .overview-section {{ margin-bottom: 16px; }}
    .overview-section:last-child {{ margin-bottom: 0; }}
    .overview-section h3 {{ font-size: 14px; color: #f57f17; margin-bottom: 8px;
                            border-left: 3px solid #f57f17; padding-left: 8px; }}
    .overview-section p {{ color: #555; font-size: 13px; line-height: 1.6; padding-left: 11px; }}
    .overview-section ul {{ margin-left: 28px; color: #555; font-size: 13px; }}
    .overview-section li {{ margin-bottom: 6px; line-height: 1.6; }}
    .info {{ padding: 16px 32px; font-size: 13px; color: #666; border-bottom: 1px solid #eee; }}
    .info span {{ margin-right: 24px; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th {{ background: #f0f0f0; padding: 12px 16px; text-align: left; font-size: 13px;
          color: #555; border-bottom: 2px solid #ddd; }}
    td {{ padding: 10px 16px; border-bottom: 1px solid #eee; font-size: 13px; vertical-align: top; }}
    tr.pass td.status {{ color: #2e7d32; font-weight: bold; }}
    tr.fail td.status {{ color: #c62828; font-weight: bold; }}
    tr.error td.status {{ color: #e65100; font-weight: bold; }}
    tr.skip td.status {{ color: #7b1fa2; font-weight: bold; }}
    tr.fail {{ background: #fff5f5; }}
    tr.error {{ background: #fff8e1; }}
    td.detail {{ max-width: 300px; word-break: break-all; color: #666; }}
    .footer {{ padding: 16px 32px; text-align: center; color: #999; font-size: 12px; }}
</style>
</head>
<body>
<div class="container">
    <div class="header {status_class}">
        <h1>{report_title}</h1>
        <p>{overall} | {result.total} 个步骤 | 耗时 {result.duration:.2f}s</p>
    </div>{overview_html}
    <div class="summary">
        <div class="summary-card card-total">
            <div class="label">总计</div><div class="value">{result.total}</div>
        </div>
        <div class="summary-card card-pass">
            <div class="label">通过</div><div class="value">{result.passed}</div>
        </div>
        <div class="summary-card card-fail">
            <div class="label">失败</div><div class="value">{result.failed}</div>
        </div>
        <div class="summary-card card-error">
            <div class="label">错误</div><div class="value">{result.errors}</div>
        </div>
        <div class="summary-card card-skip">
            <div class="label">跳过</div><div class="value">{result.skipped}</div>
        </div>
        <div class="summary-card card-time">
            <div class="label">耗时</div><div class="value">{result.duration:.1f}s</div>
        </div>
    </div>
    <div class="info">
        <span>脚本: {self._escape(result.script_name)}</span>
        <span>开始: {start_str}</span>
        <span>结束: {end_str}</span>
    </div>
    <table>
        <thead>
            <tr>
                <th>#</th>
                <th>测试步骤</th>
                <th>描述</th>
                <th>状态</th>
                <th>耗时</th>
                <th>详情</th>
            </tr>
        </thead>
        <tbody>{rows}
        </tbody>
    </table>
    <div class="footer">{report_title} | 生成时间: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</div>
</div>
</body>
</html>"""

    @staticmethod
    def _escape(text: str) -> str:
        return (text
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace('"', "&quot;"))

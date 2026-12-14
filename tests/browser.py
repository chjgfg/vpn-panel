"""可选的 Edge 端到端测试。示例地址来自文档保留网段，不连接真实服务器。"""
import math, sys, threading, time, secrets
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from playwright.sync_api import sync_playwright, expect
from src import monitor, panel


def example():
    db=monitor.Store(':memory:')
    now=int(time.time())
    info=dict(active=True,logging=True,present=True,paused=False,memory=16506000,state='active')
    ips=['192.0.2.17','198.51.100.86','203.0.113.31']
    for i,ip in enumerate(ips):
        for k in range(7):
            t=now-k*86400
            db.db.execute('INSERT INTO daily VALUES(?,?,?,?,?,?,?)',(monitor.day(t),ip,116121845*(k+1),593002994*(i+1),107+i,t-1200,t-300))
        db.add_visit(now-10,(ip,45332,'tcp','docs.example.org',443))
    db.sample(now-180,{},info)
    up=down=0
    for n in range(90):
        up+=int(330000*(2+math.sin(n*.47)+.4*math.cos(n*.8)))
        down+=int(1200000*(2+math.sin(n*.19)+.55*math.sin(n*.46))*(1+.1*math.sin(n*1.68)))
        db.sample(now-178+2*n,{(ips[i%2],32000+i,str(i)):(up//9,down//9,38.2) for i in range(9)},info)
    return db


def check_errors(page):
    btn=page.locator('#ips .ip-tools [data-ip]').first
    ip=btn.get_attribute('data-ip')
    toast=page.locator('#toast')
    for status,body,reason in [(404,'','找不到接口'),(200,'','没有返回内容'),(200,'{"x":','数据不完整'),
            (200,'{}','缺少必要数据'),(502,'<html>private-dump</html>','网关'),
            (200,'<html>private-dump</html>','网页'),(500,'','服务器内部错误'),
            (500,'{"error":"异常 private-dump"}','服务器内部错误')]:
        page.route('**/api/ip?*',lambda r:r.fulfill(status=status,body=body,content_type='application/json'),times=1)
        btn.click();expect(toast).to_be_visible()
        text=toast.inner_text()
        assert all(x in text for x in (ip,'详情',f'HTTP {status}',reason)),text
        assert 'private-dump' not in text and 'Unexpected' not in text
        if status==404:
            print(text)
            page.set_viewport_size({'width':390,'height':650})
            assert toast.evaluate('el=>el.scrollWidth<=el.clientWidth && el.getBoundingClientRect().right<=innerWidth')
            page.set_viewport_size({'width':1340,'height':1080})
        page.evaluate("$('toast').hidden=true")
    page.evaluate('''()=>{
        window.originalFetch=window.fetch;
        window.fetch=(url,opt)=>url.startsWith("./api/ip?")
            ?Promise.reject(new DOMException("","TimeoutError")):window.originalFetch(url,opt);
    }''')
    btn.click();expect(toast).to_contain_text('等待超过 8 秒')
    page.evaluate("window.fetch=window.originalFetch;$('toast').hidden=true")
    page.route('**/api/ip?*',lambda r:r.abort(),times=1)
    btn.click();expect(toast).to_contain_text('网络')
    page.evaluate("$('toast').hidden=true")
    btn.click();page.wait_for_selector('#detail[open]');page.click('#closeDetail')
    page.route('**/api/logout',lambda r:r.fulfill(status=503,body=''),times=1)
    page.click('#logout');expect(toast).to_contain_text('退出登录')
    assert page.is_visible('#main')
    page.evaluate("$('toast').hidden=true")
    print('Edge PASS · IP detail errors, status codes, privacy, network failure, recovery, logout failure')


def check_polling(page,app):
    # 只使用本地内存数据，服务操作由替身接收。
    app.preview=False
    app.store.info.update(active=True,paused=False,stopped=False)
    page.evaluate('refresh()')
    page.click('[data-tab=overview]')
    first=page.locator('#ips [data-limit]').first
    with patch.object(panel.svc,'installed',return_value=True),patch('src.iplimits.apply') as apply:
        for mode,label in [('set','已限速'),('block','已禁用'),('clear','限制')]:
            first.click()
            page.click('[data-mode='+mode+']')
            if mode=='set':
                page.fill('#rateUp','2');page.fill('#rateDown','8');page.fill('#quota','100')
            page.fill('#limitPassword',app.config['PANEL_PASSWORD'])
            page.click('#limitCommit')
            expect(first).to_have_text(label)
        assert apply.call_count==3
        apply.assert_called_with(())
    page.click('[data-tab=manage]')
    page.evaluate("document.getElementById('toast').hidden=true")
    controls=['#switchVpn','#restartVpn','#stopVpn','#download','#manage .logging']
    def ready():
        assert page.is_hidden('#notice') and page.is_hidden('#toast')
        assert page.inner_text('#status')=='运行中'
        assert all(page.is_enabled(key) for key in controls)
    ready()
    page.route('**/api/status',lambda r:r.abort(),times=1)
    page.evaluate('refresh()')
    ready()
    for selector in controls:
        page.click(selector)
        expect(page.locator('#confirm')).to_be_visible()
        page.click('#cancel')
    page.click('[data-tab=overview]')
    page.locator('#ips .ip').first.click()
    page.wait_for_selector('#detail[open]')
    page.route('**/api/ip?*',lambda r:r.abort(),times=1)
    page.evaluate('refresh()')
    assert page.is_visible('#ipdata table')
    page.click('#closeDetail')
    page.click('[data-tab=manage]')
    ready()
    app.store.error='采样失败，显示上次数据'
    page.evaluate('refresh()')
    ready()
    app.store.error=''
    app.store.busy='暂停 VPN'
    page.evaluate('refresh()')
    assert all(page.is_disabled(key) for key in controls)
    app.store.busy=''
    expect(page.locator('#restartVpn')).to_be_enabled(timeout=7000)
    ready()
    page.click('#download');page.fill('#again','test')
    page.route('**/api/client',lambda r:r.fulfill(status=502,body='<html>private-dump</html>'),times=1)
    page.click('#commit');expect(page.locator('#actionError')).to_contain_text('HTTP 502')
    assert 'private-dump' not in page.inner_text('#actionError')
    page.route('**/api/client',lambda r:r.fulfill(status=200,body='<html>private-dump</html>',content_type='text/html'),times=1)
    page.click('#commit');expect(page.locator('#actionError')).to_contain_text('已取消下载')
    page.route('**/api/client',lambda r:r.fulfill(status=200,body='',content_type='application/yaml'),times=1)
    page.click('#commit');expect(page.locator('#actionError')).to_contain_text('文件为空')
    page.click('#cancel')
    page.click('#restartVpn')
    page.route('**/api/action',lambda r:r.fulfill(status=202,body=''),times=1)
    page.click('#commit');expect(page.locator('#actionError')).to_contain_text('先核对操作记录')
    page.click('#commit')
    expect(page.locator('#actionError')).to_contain_text('测试操作未执行')
    expect(page.locator('#actionError')).to_contain_text('HTTP 409')
    page.click('#cancel')
    app.preview=True
    page.evaluate('refresh()')
    print('Edge PASS · silent polling, detail failure, 5 action dialogs, busy lock, automatic recovery')


def check_ip_pages(page,app):
    db=app.store
    now=int(time.time())
    with db.lock,db.db:
        db.db.executemany('INSERT INTO daily VALUES(?,?,?,?,?,?,?)',
            [(monitor.day(now),f'203.0.113.{i}',1024,1024,1,now-600,now-600+i) for i in range(100,122)])
        db.db.execute("INSERT INTO ip_limits VALUES('2001:db8::a',2,8,10,1)")
    page.evaluate('refresh()')
    rows=page.locator('#ips tbody tr')
    count=page.locator('#ipPager .count')
    expect(count).to_have_text('共 26 条 · 1 / 3 页')
    expect(rows).to_have_count(10)
    expect(rows.first).to_contain_text('192.0.2.17')
    page.click('#ipPager [data-page="2"]')
    expect(count).to_have_text('共 26 条 · 2 / 3 页')
    page.fill('#ipPager input','3')
    with page.expect_request('**/api/status',timeout=3500):pass
    start=time.monotonic()
    with page.expect_request('**/api/status',timeout=3500):pass
    elapsed=time.monotonic()-start
    assert 1.5<elapsed<3,elapsed
    with page.expect_response('**/api/ips',timeout=3500) as response:pass
    assert response.value.request.post_data_json['page']==2
    expect(count).to_have_text('共 26 条 · 2 / 3 页')
    assert page.input_value('#ipPager input')=='3'
    page.click('#ipPager form button')
    expect(rows).to_have_count(6)
    rows.first.locator('.ip-tools .ip').click()
    page.click('#detailLimit')
    expect(page.locator('#monthUsed')).to_have_text('本月已用 2.00 KB')
    page.click('#limitCancel');page.click('#closeDetail')
    page.fill('#search','192.0.2.17')
    expect(rows).to_have_count(1)
    expect(page.locator('#total')).to_have_text('已记录 26 个来源 IP')
    page.click('[data-tab=history]')
    page.fill('#find','198.51.100.86')
    page.locator('#visits [data-ip="198.51.100.86"]').first.click()
    page.click('#detailLimit')
    expect(page.locator('#limitIP')).to_have_text('198.51.100.86')
    assert page.inner_text('#monthUsed')!='本月已用 0 B'
    page.click('#limitCancel');page.click('#closeDetail')
    page.click('[data-tab=overview]')
    page.fill('#search','DB8::A')
    expect(rows.first).to_contain_text('已禁用')
    rows.first.locator('[data-limit]').click()
    expect(page.locator('#limitIP')).to_have_text('2001:db8::a')
    page.click('[data-mode=set]')
    assert page.input_value('#rateDown')=='8'
    page.click('#limitCancel')
    page.fill('#search','unmatched');expect(rows).to_have_count(0)
    page.fill('#search','');expect(rows).to_have_count(10)
    page.select_option('#ipPager select','20');expect(rows).to_have_count(20)
    page.set_viewport_size({'width':390,'height':740})
    assert page.evaluate('document.body.scrollWidth<=innerWidth')
    page.locator('#ipPager').get_by_text('下一页').click()
    expect(rows).to_have_count(6)
    page.select_option('#ipPager select','10');expect(rows).to_have_count(10)
    page.set_viewport_size({'width':1340,'height':1080})
    print(f'Edge PASS · 26 IPs, page retention, search, jump, details, limits, mobile, polling {elapsed:.2f}s')


def check_pagination(page,app):
    db=app.store
    for i in range(27):db.audit('操作 '+str(i),'已完成')
    now=int(time.time())
    for i in range(644):db.add_visit(now-120,('192.0.2.17',43210,'tcp',f'item{i}.example.net',443))
    page.click('[data-tab=manage]')
    expect(page.locator('#audit tbody tr')).to_have_count(5)
    expect(page.locator('#auditPager .count')).to_have_text('共 27 条 · 1 / 6 页')
    page.click('#auditPager [data-page="6"]')
    expect(page.locator('#audit tbody tr')).to_have_count(2)
    expect(page.locator('#audit')).to_contain_text('操作 0')
    db.audit('插入新记录','开始')
    with page.expect_response('**/api/audit'):page.evaluate('refresh()')
    expect(page.locator('#auditPager .count')).to_have_text('共 27 条 · 6 / 6 页')
    page.click('#auditPager [data-page="1"]')
    expect(page.locator('#audit')).to_contain_text('插入新记录')
    page.select_option('#auditPager select','10')
    expect(page.locator('#audit tbody tr')).to_have_count(10)
    page.click('[data-tab=history]')
    page.fill('#find','item')
    page.fill('[name=ip]','192.0.2.17');page.fill('[name=host]','EXAMPLE.NET')
    page.select_option('[name=proto]','tcp');page.fill('[name=port]','443')
    page.click('[data-period=hour]')
    count=page.locator('#historyPager .count')
    expect(count).to_have_text('共 644 条 · 1 / 13 页')
    page.fill('#historyPager input','8');page.click('#historyPager form button')
    expect(count).to_have_text('共 644 条 · 8 / 13 页')
    db.add_visit(now,('192.0.2.17',43210,'tcp','item-new.example.net',443))
    page.fill('#historyPager input','4')
    with page.expect_response('**/api/search'):page.evaluate('refresh()')
    expect(count).to_have_text('共 644 条 · 8 / 13 页')
    assert page.input_value('#historyPager input')=='4'
    assert page.input_value('[name=host]')=='EXAMPLE.NET'
    expect(page.locator('#visits tbody tr').first).to_contain_text('item293.example.net')
    page.select_option('#historyPager select','200')
    expect(count).to_have_text('共 645 条 · 1 / 4 页')
    page.click('#historyPager [data-page="4"]')
    expect(page.locator('#visits tbody tr')).to_have_count(45)
    page.fill('[name=port]','80');page.click('#filters .primary')
    expect(count).to_have_text('共 0 条 · 1 / 1 页')
    page.click('#filters [type=reset]')
    expect(count).to_have_text('共 648 条 · 1 / 4 页')
    print('Edge PASS · 27 audit rows, 644 filtered visits, page 8 stable on insert, reset and 200/page')


def main():
    pw=secrets.token_urlsafe(28)
    prefix=secrets.token_hex(16)
    app=panel.App({'PANEL_PREFIX':prefix,'SERVER_IP':'192.0.2.10','PANEL_PASSWORD':pw},example(),preview=True)
    server=panel.server(app,0)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    with sync_playwright() as p:
        browser=p.chromium.launch(channel='msedge',headless=True)
        page=browser.new_page(viewport={'width':1340,'height':1080},locale='zh-CN')
        errors=[]
        page.on('pageerror',lambda e:errors.append(str(e)))
        page.set_default_timeout(5000)
        origin='http://127.0.0.1:'+str(server.server_port)
        assert page.request.get(origin+'/').status==404
        assert page.request.get(origin+'/wrong/app.js').status==404
        assert page.goto(origin+'/'+prefix).status==200
        assert page.url==origin+'/'+prefix+'/'
        assert page.evaluate('document.styleSheets.length')>0
        assert page.title()=='潮汐 VPN'
        icon=page.locator('link[rel=icon]').evaluate('link=>link.href')
        assert icon==page.url+'favicon.svg'
        assert page.request.get(icon).headers['content-type'].startswith('image/svg+xml')
        page.evaluate('async url=>{const img=new Image();img.src=url;await img.decode()}',icon)
        form=page.locator('#loginForm').inner_html()
        assert '.env' not in form and 'PANEL_PASSWORD' not in form
        assert page.get_attribute('#pass','placeholder')=='请输入密码'
        assert page.inner_text('#loginForm button')=='登录'
        expect(page.locator('#loginForm')).to_be_visible()
        expect(page.locator('#loginError')).to_have_text('')
        page.fill('#pass','wrong');page.click('#loginForm button')
        expect(page.locator('#loginError')).to_contain_text('面板密码不正确')
        print('Edge PASS · tab title, prefixed SVG decoded, login copy, bad password')
        page.fill('#pass',pw);page.click('#loginForm button');page.wait_for_selector('#ips .ip')
        assert page.inner_text('#online')=='2'
        check_errors(page)
        assert any(c['name']=='vp_sid' and c['path']=='/'+prefix+'/' for c in page.context.cookies())
        if len(sys.argv)==2:
            page.screenshot(path=sys.argv[1], full_page=True)
        page.click('#week');page.click('#monthView');page.click('#real')
        page.locator('#ips .ip').first.click();page.wait_for_selector('#ipdata table');assert 'docs.example.org' in page.inner_text('#ipdata')
        for width,height in [(1340,730),(390,650)]:
            page.set_viewport_size({'width':width,'height':height})
            before=page.locator('#closeDetail').bounding_box()
            assert page.locator('#ipdata').evaluate('e=>{e.scrollTop=e.scrollHeight;return e.scrollTop>0}')
            assert page.locator('#closeDetail').bounding_box()==before
            page.click('#closeDetail')
            if width>400:page.locator('#ips .ip').first.click();page.wait_for_selector('#detail[open]')
        page.set_viewport_size({'width':1340,'height':1080})
        print('Edge PASS · fixed header at desktop and mobile scroll bottom')
        page.click('[data-tab=history]');page.fill('#find','example.org')
        rows=page.locator('#visits tbody tr')
        expect(rows).to_have_count(3)
        page.fill('#find','198.51.100.86');expect(rows).to_have_count(1)
        page.fill('#find','unmatched');expect(rows).to_have_count(0)
        page.fill('#find','DOCS.EXAMPLE.ORG');expect(rows).to_have_count(3)
        page.route('**/api/search',lambda r:r.abort(),times=1)
        page.evaluate('renderHistory()')
        assert page.is_hidden('#toast') and rows.count()==3
        check_pagination(page,app)
        page.click('[data-tab=manage]');assert page.is_disabled('[data-action=uninstall]')
        assert page.is_disabled('#stopVpn') and page.is_disabled('#restartVpn')
        for active,paused,text in [(True,False,'暂停 VPN'),(False,True,'继续 VPN'),(False,False,'启动 VPN')]:
            app.store.info.update(active=active,paused=paused,stopped=not(active or paused))
            page.evaluate('refresh()')
            expect(page.locator('#switchVpn')).to_have_text(text)
        with patch.object(app,'operate',return_value=(409,'测试操作未执行')) as operation:
            check_polling(page,app)
            operation.assert_called_once()
        page.click('[data-tab=overview]')
        check_ip_pages(page,app)
        page.set_viewport_size({'width':390,'height':844})
        for t in ('manage','history','overview'):
            page.click('[data-tab='+t+']');assert page.evaluate('document.body.scrollWidth <= innerWidth'),t
        app.sessions.clear()
        expect(page.locator('#loginError')).to_contain_text('登录已失效',timeout=7000)
        page.fill('#pass',pw);page.click('#loginForm button');page.wait_for_selector('#main')
        page.click('#logout');page.wait_for_selector('#loginForm');assert not errors,errors
        expect(page.locator('#loginError')).to_have_text('')
        print('Edge PASS · prefix gate, redirect, cookie scope, login, 3 charts, IP detail, history, preview lock, mobile 390px, logout')
        browser.close()
    server.shutdown();server.server_close()

if __name__=='__main__':main()

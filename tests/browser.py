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
    page.click('#restartVpn')
    page.click('#commit')
    expect(page.locator('#actionError')).to_have_text('测试操作未执行')
    page.click('#cancel')
    app.preview=True
    page.evaluate('refresh()')
    print('Edge PASS · silent polling, detail failure, 5 action dialogs, busy lock, automatic recovery')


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
        print('Edge PASS · tab title, prefixed SVG decoded, login copy')
        page.fill('#pass',pw);page.click('#loginForm button');page.wait_for_selector('#ips .ip')
        assert page.inner_text('#online')=='2'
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
        page.set_viewport_size({'width':390,'height':844})
        for t in ('manage','history','overview'):
            page.click('[data-tab='+t+']');assert page.evaluate('document.body.scrollWidth <= innerWidth'),t
        page.click('#logout');page.wait_for_selector('#loginForm');assert not errors,errors
        print('Edge PASS · prefix gate, redirect, cookie scope, login, 3 charts, IP detail, history, preview lock, mobile 390px, logout')
        browser.close()
    server.shutdown();server.server_close()

if __name__=='__main__':main()

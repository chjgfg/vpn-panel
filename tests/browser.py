"""可选的 Edge 端到端测试。示例地址来自文档保留网段，不连接真实服务器。"""
import math, sys, threading, time, secrets
from pathlib import Path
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
        page.fill('#pass',pw);page.click('#loginForm button');page.wait_for_selector('#ips .ip')
        assert page.inner_text('#online')=='2'
        assert any(c['name']=='vp_sid' and c['path']=='/'+prefix+'/' for c in page.context.cookies())
        if len(sys.argv)==2:
            page.screenshot(path=sys.argv[1], full_page=True)
        page.click('#week');page.click('#monthView');page.click('#real')
        page.locator('#ips .ip').first.click();page.wait_for_selector('#ipdata table');assert 'docs.example.org' in page.inner_text('#ipdata')
        page.click('#closeDetail');page.click('[data-tab=history]');page.fill('#find','example.org')
        rows=page.locator('#visits tbody tr')
        expect(rows).to_have_count(3)
        page.fill('#find','198.51.100.86');expect(rows).to_have_count(1)
        page.fill('#find','unmatched');expect(rows).to_have_count(0)
        page.fill('#find','DOCS.EXAMPLE.ORG');expect(rows).to_have_count(3)
        page.click('[data-tab=manage]');assert page.is_disabled('[data-action=uninstall]')
        assert page.is_disabled('#stopVpn') and page.is_disabled('#restartVpn')
        for active,paused,text in [(True,False,'暂停 VPN'),(False,True,'继续 VPN'),(False,False,'启动 VPN')]:
            app.store.info.update(active=active,paused=paused,stopped=not(active or paused))
            page.evaluate('refresh()')
            expect(page.locator('#switchVpn')).to_have_text(text)
        page.set_viewport_size({'width':390,'height':844})
        for t in ('manage','history','overview'):
            page.click('[data-tab='+t+']');assert page.evaluate('document.body.scrollWidth <= innerWidth'),t
        page.click('#logout');page.wait_for_selector('#loginForm');assert not errors,errors
        print('Edge PASS · prefix gate, redirect, cookie scope, login, 3 charts, IP detail, history, preview lock, mobile 390px, logout')
        browser.close()
    server.shutdown();server.server_close()

if __name__=='__main__':main()

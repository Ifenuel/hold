"""Self-hosted Hold Platform dashboard served by the same FastAPI service."""
from __future__ import annotations

import re
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse

DASHBOARD_HTML = r'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#070B12">
<title>Hold Platform — workspace</title>
<style>
@font-face{font-family:'Inter';src:url('/platform-assets/Inter-400.woff2') format('woff2');font-weight:400;font-display:swap}
@font-face{font-family:'Inter';src:url('/platform-assets/Inter-500.woff2') format('woff2');font-weight:500;font-display:swap}
@font-face{font-family:'Inter';src:url('/platform-assets/Inter-600.woff2') format('woff2');font-weight:600;font-display:swap}
@font-face{font-family:'Space Grotesk';src:url('/platform-assets/SpaceGrotesk-600.woff2') format('woff2');font-weight:600;font-display:swap}
@font-face{font-family:'Space Grotesk';src:url('/platform-assets/SpaceGrotesk-700.woff2') format('woff2');font-weight:700;font-display:swap}
@font-face{font-family:'JetBrains Mono';src:url('/platform-assets/JetBrainsMono-400.woff2') format('woff2');font-weight:400;font-display:swap}
@font-face{font-family:'JetBrains Mono';src:url('/platform-assets/JetBrainsMono-500.woff2') format('woff2');font-weight:500;font-display:swap}
:root{color-scheme:dark;--bg:#070B12;--bg2:#0A111D;--panel:#0E1728;--panel2:#132039;--line:rgba(132,166,255,.14);--line2:rgba(132,166,255,.26);--text:#F3F6FF;--muted:#A8B7D4;--dim:#7587A8;--blue:#3D63FF;--blue2:#2442F5;--cyan:#62E4FF;--lime:#D8FF3E;--hold:#FF8A80;--check:#FFC96B;--ok:#71E3AA;--panel-bg:linear-gradient(160deg,rgba(19,32,57,.94),rgba(9,16,29,.96))}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;min-height:100vh;background:radial-gradient(900px 520px at 78% -10%,rgba(61,99,255,.20),transparent 62%),radial-gradient(640px 380px at 12% 4%,rgba(98,228,255,.07),transparent 60%),var(--bg);color:var(--text);font-family:'Inter',-apple-system,BlinkMacSystemFont,'Segoe UI',Arial,sans-serif;font-size:15px;line-height:1.55;-webkit-font-smoothing:antialiased}
button,input,select,textarea{font:inherit;color:inherit}
button{cursor:pointer}
button:disabled{opacity:.5;cursor:not-allowed}
:focus-visible{outline:2px solid var(--cyan);outline-offset:2px;border-radius:8px}
.hidden{display:none!important}
h1,h2,h3,.brand{font-family:'Space Grotesk','Inter',sans-serif;letter-spacing:-.035em}
.mono{font-family:'JetBrains Mono',ui-monospace,SFMono-Regular,Menlo,monospace}
.muted{color:var(--muted)}
.dim{color:var(--dim)}
.small{font-size:12.5px}
.brand{display:flex;align-items:center;gap:11px;font-size:20px;font-weight:700;color:var(--text);text-decoration:none}
.brand .glyph{width:34px;height:34px;border-radius:11px;display:grid;place-items:center;background:linear-gradient(145deg,var(--blue),var(--blue2) 70%,#162485);color:#fff;font-size:17px;font-weight:700;box-shadow:0 10px 26px rgba(61,99,255,.38),inset 0 1px 0 rgba(255,255,255,.32)}
.brand .sub{font-family:'Inter',sans-serif;font-size:12px;font-weight:500;color:var(--dim);letter-spacing:0;margin-left:4px}
.login-wrap{min-height:100vh;display:grid;place-items:center;padding:24px 16px}
.login-card{width:100%;max-width:430px;background:var(--panel-bg);border:1px solid var(--line);border-radius:24px;padding:28px 24px 24px;box-shadow:0 30px 80px rgba(2,6,15,.55);position:relative;overflow:hidden}
.login-card::before{content:"";position:absolute;left:24px;right:24px;top:0;height:1px;background:linear-gradient(90deg,transparent,rgba(98,228,255,.6),rgba(61,99,255,.45),transparent)}
.login-card h1{font-size:26px;line-height:1.1;margin:22px 0 8px}
.login-card .lead{color:var(--muted);font-size:13.5px;margin:0 0 18px;line-height:1.6}
.login-foot{margin-top:16px;padding-top:14px;border-top:1px solid var(--line);color:var(--dim);font-size:12px;line-height:1.55}
label{display:block;font-size:12px;font-weight:600;color:var(--muted);margin:12px 0 6px;letter-spacing:.01em}
input[type=email],input[type=password],input[type=number],input[type=text],input[type=url],select,textarea{width:100%;min-height:46px;background:rgba(8,14,25,.8);border:1px solid var(--line2);border-radius:12px;padding:11px 13px;font-size:15px;color:var(--text)}
textarea{min-height:110px;resize:vertical;line-height:1.5}
input::placeholder,textarea::placeholder{color:var(--dim)}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--blue);box-shadow:0 0 0 3px rgba(61,99,255,.18)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:44px;padding:10px 16px;border-radius:12px;border:1px solid var(--line2);background:rgba(132,166,255,.06);color:var(--text);font-size:13.5px;font-weight:600;line-height:1.15;white-space:nowrap;transition:background .16s,border-color .16s,transform .16s,box-shadow .16s}
.btn:hover{background:rgba(132,166,255,.13);border-color:rgba(132,166,255,.42);transform:translateY(-1px)}
.btn.primary{background:linear-gradient(135deg,var(--blue),var(--blue2));border-color:transparent;color:#fff;box-shadow:0 10px 24px rgba(36,66,245,.28)}
.btn.primary:hover{background:linear-gradient(135deg,#4C72FF,#1B34D8);box-shadow:0 12px 28px rgba(36,66,245,.4)}
.btn.small{min-height:38px;padding:8px 12px;font-size:12.5px;border-radius:10px}
.btn.block{width:100%}
.btn.danger{color:var(--hold);border-color:rgba(255,138,128,.3);background:transparent}
.btn.danger:hover{background:rgba(255,138,128,.1);border-color:rgba(255,138,128,.6)}
.btn.ghost{background:transparent;border-color:var(--line);color:var(--muted)}
.btn.ghost:hover{color:var(--text);border-color:var(--line2);background:rgba(132,166,255,.07)}
.btn:disabled{opacity:.45;cursor:not-allowed;transform:none}
.form-msg{display:none;margin-top:12px;padding:10px 12px;border-radius:10px;font-size:13px;line-height:1.45;border:1px solid rgba(255,138,128,.35);background:rgba(255,138,128,.1);color:#FFD5D0}
.form-msg.show{display:block}
.form-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 14px}
.form-grid .full{grid-column:1/-1}
.form-actions{margin-top:16px;display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.app-shell{min-height:100vh}
.m-head{display:none;position:sticky;top:0;z-index:35;align-items:center;justify-content:space-between;padding:12px 14px;background:rgba(7,11,18,.92);backdrop-filter:blur(14px);border-bottom:1px solid var(--line)}
.menu-btn{width:44px;height:44px;border-radius:12px;border:1px solid var(--line2);background:rgba(132,166,255,.06);color:var(--text);display:grid;place-items:center}
.menu-btn svg{width:20px;height:20px}
.m-backdrop{position:fixed;inset:0;z-index:38;background:rgba(2,6,15,.62);backdrop-filter:blur(3px)}
.mobile-menu{position:fixed;top:68px;right:12px;z-index:40;width:min(310px,calc(100vw - 24px));max-height:calc(100vh - 86px);overflow:auto;padding:10px;border:1px solid var(--line2);border-radius:18px;background:linear-gradient(170deg,rgba(19,32,57,.99),rgba(9,16,29,.99));box-shadow:0 26px 70px rgba(0,0,0,.55)}
.mobile-menu .m-user{padding:10px 10px 12px;border-bottom:1px solid var(--line);margin-bottom:6px}
.mobile-menu .m-user strong{display:block;font-size:13.5px}
.mobile-menu .m-user span{display:block;font-size:11.5px;color:var(--dim);overflow-wrap:anywhere;margin-top:2px}
.m-nav-btn{display:flex;align-items:center;justify-content:space-between;gap:10px;width:100%;min-height:44px;padding:0 12px;border:0;border-radius:12px;background:transparent;color:var(--muted);font-size:14px;font-weight:500;text-align:left}
.m-nav-btn:hover{color:var(--text);background:rgba(132,166,255,.07)}
.m-nav-btn.on{color:#fff;background:linear-gradient(100deg,rgba(61,99,255,.95),rgba(36,66,245,.78));font-weight:600;box-shadow:0 10px 26px rgba(36,66,245,.28)}
.m-logout{margin-top:6px;padding-top:8px;border-top:1px solid var(--line)}
.shell{display:grid;grid-template-columns:252px minmax(0,1fr);min-height:100vh}
.side{position:sticky;top:0;height:100vh;display:flex;flex-direction:column;padding:24px 14px 18px;background:linear-gradient(180deg,rgba(10,17,29,.98),rgba(6,10,18,.98));border-right:1px solid var(--line);overflow-y:auto}
.side .brand{padding:0 8px 18px}
.org-card{position:relative;padding:13px 13px 13px 16px;margin-bottom:16px;border:1px solid var(--line);border-radius:16px;background:linear-gradient(140deg,rgba(20,35,62,.9),rgba(9,16,29,.85));overflow:hidden}
.org-card::before{content:"";position:absolute;left:0;top:12px;bottom:12px;width:3px;border-radius:0 3px 3px 0;background:linear-gradient(180deg,var(--cyan),var(--blue))}
.org-card .ol{font-family:'JetBrains Mono',monospace;font-size:9.5px;letter-spacing:.14em;text-transform:uppercase;color:var(--dim)}
.org-card .on{font-size:14px;font-weight:600;margin:4px 0 7px;overflow-wrap:anywhere;line-height:1.35}
.org-card .os{font-size:11px;color:var(--dim);overflow-wrap:anywhere}
.side-nav{display:flex;flex-direction:column;gap:3px;flex:1}
.side-nav button{display:flex;align-items:center;justify-content:space-between;gap:8px;min-height:44px;padding:0 12px;border:0;border-radius:12px;background:transparent;color:var(--muted);font-size:14px;font-weight:500;text-align:left;transition:background .16s,color .16s}
.side-nav button:hover{color:var(--text);background:rgba(132,166,255,.07)}
.side-nav button.on{color:#fff;background:linear-gradient(100deg,rgba(61,99,255,.95),rgba(36,66,245,.78));box-shadow:0 10px 26px rgba(36,66,245,.28);font-weight:600}
.nav-count{font-family:'JetBrains Mono',monospace;font-size:10px;padding:2px 7px;border-radius:999px;background:rgba(255,138,128,.16);color:var(--hold);border:1px solid rgba(255,138,128,.25)}
.side-nav button.on .nav-count{background:rgba(255,255,255,.18);color:#fff;border-color:transparent}
.side-user{border-top:1px solid var(--line);margin-top:14px;padding:13px 8px 0}
.side-user .su-name{font-size:13px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.side-user .su-mail{font-size:11.5px;color:var(--dim);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:2px}
.side-user .btn{width:100%;margin-top:10px;min-height:40px;padding:8px 10px}
.main-wrap{min-width:0;display:flex;flex-direction:column}
.topline{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:18px 34px 0;max-width:1140px;width:100%;margin:0 auto}
.crumb{font-family:'JetBrains Mono',monospace;font-size:10.5px;letter-spacing:.13em;text-transform:uppercase;color:var(--dim)}
.topline .top-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
main{width:100%;max-width:1140px;margin:0 auto;padding:22px 34px 72px;min-width:0}
.page-head{margin-bottom:22px}
.eyebrow{display:inline-flex;align-items:center;gap:8px;font-family:'JetBrains Mono',monospace;font-size:10.5px;font-weight:500;letter-spacing:.15em;text-transform:uppercase;color:var(--cyan)}
.eyebrow::before{content:"";width:18px;height:1px;background:var(--cyan)}
.page-head h1{font-size:clamp(30px,4vw,42px);line-height:1.03;font-weight:700;margin:10px 0 8px}
.page-head p{color:var(--muted);font-size:14px;line-height:1.6;margin:0;max-width:720px}
.panel{position:relative;background:var(--panel-bg);border:1px solid var(--line);border-radius:22px;padding:22px;margin-bottom:18px;box-shadow:0 20px 50px rgba(2,6,15,.25);overflow:hidden;min-width:0}
.panel::before{content:"";position:absolute;left:22px;right:22px;top:0;height:1px;background:linear-gradient(90deg,transparent,rgba(98,228,255,.55),rgba(61,99,255,.4),transparent)}
.panel-head{display:flex;align-items:flex-start;justify-content:space-between;gap:14px;flex-wrap:wrap;margin-bottom:14px}
.panel h2{font-size:19px;font-weight:600;margin:0 0 4px}
.panel .sub{color:var(--muted);font-size:13px;line-height:1.55;margin:0;max-width:640px}
.panel h3{font-size:15px;font-weight:600;margin:0 0 8px}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:18px}
.stat{position:relative;padding:18px;border:1px solid var(--line);border-radius:18px;background:linear-gradient(155deg,rgba(19,32,57,.9),rgba(9,16,29,.94));overflow:hidden}
.stat::before{content:"";position:absolute;left:16px;right:16px;top:0;height:1px;background:linear-gradient(90deg,transparent,rgba(98,228,255,.4),transparent)}
.stat .label{font-family:'JetBrains Mono',monospace;font-size:10px;letter-spacing:.13em;text-transform:uppercase;color:var(--dim)}
.stat .value{font-family:'Space Grotesk',sans-serif;font-size:34px;font-weight:700;line-height:1.05;margin-top:9px;letter-spacing:-.04em}
.stat .hint{font-size:11.5px;color:var(--dim);margin-top:5px}
.stat.blue .value{color:#C7D4FF}.stat.red .value{color:var(--hold)}.stat.amber .value{color:var(--check)}.stat.green .value{color:var(--ok)}
.steps{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}
.step{padding:14px;border:1px solid var(--line);border-radius:14px;background:rgba(132,166,255,.04);min-width:0}
.step .num{width:26px;height:26px;border-radius:8px;display:grid;place-items:center;background:rgba(61,99,255,.2);border:1px solid rgba(132,166,255,.25);font-family:'JetBrains Mono',monospace;font-size:11px;color:#D6E0FF;margin-bottom:9px}
.step strong{display:block;font-size:13.5px;margin-bottom:4px}
.step span{display:block;color:var(--muted);font-size:12.5px;line-height:1.5}
.step .link-row{margin-top:9px}
.link-btn{display:inline-flex;align-items:center;min-height:36px;padding:0;border:0;background:transparent;color:var(--cyan);font-size:12.5px;font-weight:600;text-decoration:underline;text-underline-offset:3px}
.link-btn:hover{color:#A8F0FF}
.two-col{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px}
.chip{display:inline-flex;align-items:center;gap:5px;font-family:'JetBrains Mono',monospace;font-size:10.5px;font-weight:500;letter-spacing:.03em;padding:4px 9px;border:1px solid var(--line);border-radius:999px;color:var(--muted);background:rgba(132,166,255,.05);white-space:nowrap}
.chip.crit,.chip.high,.chip.HOLD{color:var(--hold);border-color:rgba(255,138,128,.4);background:rgba(255,138,128,.1)}
.chip.medium,.chip.CHECK,.chip.open{color:var(--check);border-color:rgba(255,201,107,.4);background:rgba(255,201,107,.1)}
.chip.low,.chip.info,.chip.ok,.chip.OK,.chip.resolved{color:var(--ok);border-color:rgba(113,227,170,.35);background:rgba(113,227,170,.1)}
.chip.owner{color:var(--cyan);border-color:rgba(98,228,255,.32);background:rgba(98,228,255,.08)}
.chip.admin{color:#C7D4FF;border-color:rgba(132,166,255,.35);background:rgba(61,99,255,.14)}
.chip.analyst{color:#FFD98A;border-color:rgba(255,201,107,.35);background:rgba(255,201,107,.09)}
.chip.viewer{color:var(--muted)}
.empty{padding:26px 16px;border:1px dashed var(--line2);border-radius:16px;text-align:center;color:var(--muted);font-size:13.5px;line-height:1.6}
.empty strong{display:block;color:var(--text);font-size:14.5px;margin-bottom:4px}
.empty .btn{margin-top:12px}
.toolbar{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:12px}
.search{position:relative;flex:1 1 220px;max-width:360px}
.search input{padding-left:38px}
.search svg{position:absolute;left:13px;top:50%;transform:translateY(-50%);width:16px;height:16px;color:var(--dim);pointer-events:none}
.filter-row{display:flex;gap:6px;flex-wrap:wrap}
.filter-btn{min-height:38px;padding:7px 13px;border-radius:999px;border:1px solid var(--line);background:transparent;color:var(--muted);font-size:12.5px;font-weight:600}
.filter-btn:hover{color:var(--text);border-color:var(--line2)}
.filter-btn.on{background:rgba(61,99,255,.2);border-color:rgba(132,166,255,.45);color:#fff}
.list-count{font-family:'JetBrains Mono',monospace;font-size:11px;color:var(--dim);white-space:nowrap}
.data-table{width:100%;border-collapse:collapse;font-size:13.5px}
.data-table th{text-align:left;padding:0 10px 10px;color:var(--dim);font-family:'JetBrains Mono',monospace;font-size:10px;font-weight:500;letter-spacing:.1em;text-transform:uppercase;border-bottom:1px solid var(--line);white-space:nowrap}
.data-table td{padding:13px 10px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
.data-table tr:last-child td{border-bottom:0}
.data-table .strong{font-weight:600;color:var(--text)}
.data-table .subline{display:block;color:var(--dim);font-size:12px;margin-top:2px}
.row-actions{display:flex;gap:7px;flex-wrap:wrap;justify-content:flex-end}
.table-wrap{overflow-x:auto}
.item-list{display:flex;flex-direction:column;gap:10px}
.item{border:1px solid var(--line);border-radius:16px;padding:14px 15px;background:rgba(10,17,30,.55);min-width:0}
.item .head{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.item .head strong{font-size:14px;font-weight:600;overflow-wrap:anywhere}
.item .meta{font-size:11.5px;color:var(--dim);margin-left:auto;white-space:nowrap}
.item .body{margin-top:6px;color:var(--muted);font-size:13px;line-height:1.55;overflow-wrap:anywhere}
.item .actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:11px}
.item .code-line{margin-top:10px;padding:8px 10px;border:1px solid var(--line);border-radius:9px;background:rgba(7,11,18,.6);font-family:'JetBrains Mono',monospace;font-size:11px;color:var(--muted);overflow-wrap:anywhere}
.alert-item .title-row{display:flex;gap:8px;align-items:flex-start;flex-wrap:wrap}
.section-title{font-family:'JetBrains Mono',monospace;font-size:10px;letter-spacing:.13em;text-transform:uppercase;color:var(--cyan);margin:24px 0 10px}
.section-title:first-child{margin-top:0}
.pager{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-top:16px;padding-top:14px;border-top:1px solid var(--line)}
.pager-info{font-family:'JetBrains Mono',monospace;font-size:10.5px;color:var(--dim)}
.pager-btns{display:flex;align-items:center;gap:5px;flex-wrap:wrap}
.pager-btns button,.pager-btns span{min-width:38px;height:38px;padding:0 11px;border-radius:10px;border:1px solid var(--line);background:transparent;color:var(--muted);font-size:12.5px;font-weight:600;display:inline-flex;align-items:center;justify-content:center}
.pager-btns button:hover:not(:disabled){color:var(--text);border-color:var(--line2);background:rgba(132,166,255,.08)}
.pager-btns button.on{background:linear-gradient(135deg,var(--blue),var(--blue2));border-color:transparent;color:#fff;box-shadow:0 8px 18px rgba(36,66,245,.28)}
.pager-btns span{color:var(--dim)}
.switch{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;padding:14px 0;border-bottom:1px solid var(--line);min-height:48px}
.switch:last-of-type{border-bottom:0}
.switch .sl{flex:1;min-width:0}
.switch .sl strong{display:block;font-size:13.5px;font-weight:600}
.switch .sl span{display:block;font-size:12.5px;color:var(--muted);margin-top:3px;line-height:1.5}
.switch input{width:22px;height:22px;accent-color:var(--blue);flex:none;margin-top:2px}
.policy-note{border:1px solid var(--line);border-radius:12px;padding:10px 12px;background:rgba(132,166,255,.04);color:var(--muted);font-size:12.5px;line-height:1.55;margin-bottom:14px}
.token-box{margin-top:12px;padding:13px;border:1px solid rgba(98,228,255,.3);border-radius:14px;background:rgba(7,11,18,.72)}
.token-box .tl{font-family:'JetBrains Mono',monospace;font-size:9.5px;letter-spacing:.12em;text-transform:uppercase;color:var(--cyan);margin-bottom:6px}
.token-value{font-family:'JetBrains Mono',monospace;font-size:12px;line-height:1.5;word-break:break-all;color:#E3EEFF}
.token-actions{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:10px}
.code-block{margin:10px 0 0;padding:13px;border:1px solid var(--line);border-radius:12px;background:rgba(4,8,15,.75);color:#C9D8F5;font-family:'JetBrains Mono',monospace;font-size:11.5px;line-height:1.6;overflow-x:auto;white-space:pre}
details.guide{border:1px solid var(--line);border-radius:14px;padding:0;background:rgba(132,166,255,.03);margin-top:14px;overflow:hidden}
details.guide summary{cursor:pointer;padding:13px 15px;font-size:13.5px;font-weight:600;list-style:none;display:flex;align-items:center;justify-content:space-between;gap:10px;min-height:48px}
details.guide summary::-webkit-details-marker{display:none}
details.guide summary::after{content:"+";color:var(--cyan);font-size:18px;font-weight:400}
details.guide[open] summary::after{content:"−"}
details.guide .guide-body{padding:0 15px 15px;border-top:1px solid var(--line);padding-top:13px}
.guide-body p{font-size:13px;color:var(--muted);margin:0 0 9px;line-height:1.6}
.guide-body ul{margin:0;padding-left:18px;color:var(--muted);font-size:13px;line-height:1.7}
.guide-body code{font-family:'JetBrains Mono',monospace;font-size:11.5px;color:#C9D8F5;background:rgba(4,8,15,.65);padding:1px 5px;border-radius:5px}
.source-guide{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin-top:10px}
.source-guide div{padding:10px 12px;border:1px solid var(--line);border-radius:11px;background:rgba(7,11,18,.4);font-size:12.5px;color:var(--muted);line-height:1.5}
.source-guide strong{display:block;color:var(--text);font-size:12.5px;margin-bottom:2px}
.modal-root{position:fixed;inset:0;z-index:100;display:grid;place-items:center;padding:18px}
.modal-backdrop{position:absolute;inset:0;background:rgba(2,6,15,.72);backdrop-filter:blur(6px)}
.modal{position:relative;width:min(440px,100%);max-height:calc(100vh - 36px);overflow:auto;border:1px solid var(--line2);border-radius:22px;padding:22px;background:linear-gradient(165deg,rgba(22,37,64,.99),rgba(9,16,29,.99));box-shadow:0 34px 90px rgba(0,0,0,.6);animation:pop .18s ease-out}
.modal::before{content:"";position:absolute;left:22px;right:22px;top:0;height:1px;background:linear-gradient(90deg,transparent,rgba(98,228,255,.65),rgba(61,99,255,.5),transparent)}
@keyframes pop{from{opacity:0;transform:translateY(8px) scale(.985)}to{opacity:1;transform:none}}
.modal-top{display:flex;align-items:flex-start;justify-content:space-between;gap:12px}
.modal-icon{width:44px;height:44px;border-radius:13px;display:grid;place-items:center;border:1px solid rgba(98,228,255,.3);background:rgba(61,99,255,.18);color:#D7E2FF}
.modal-icon svg{width:22px;height:22px}
.modal-icon.error{border-color:rgba(255,138,128,.4);background:rgba(255,138,128,.12);color:var(--hold)}
.modal-icon.success{border-color:rgba(113,227,170,.35);background:rgba(113,227,170,.12);color:var(--ok)}
.modal-x{width:38px;height:38px;border-radius:11px;border:1px solid var(--line);background:transparent;color:var(--muted);display:grid;place-items:center;font-size:19px;line-height:1}
.modal-x:hover{color:var(--text);border-color:var(--line2)}
.modal h2{font-size:21px;line-height:1.15;margin:16px 0 7px;font-weight:700}
.modal p{color:var(--muted);font-size:13.5px;line-height:1.6;margin:0;white-space:pre-line}
.modal-actions{display:flex;gap:9px;margin-top:18px;flex-wrap:wrap}
.modal-actions .btn{flex:1}
.modal-actions .btn.hidden{display:none}
@media(max-width:980px){.stats{grid-template-columns:repeat(2,minmax(0,1fr))}.steps{grid-template-columns:1fr}.two-col{grid-template-columns:1fr}.source-guide{grid-template-columns:1fr}}
@media(max-width:900px){.shell{display:block}.side{display:none}.m-head{display:flex}.topline{padding:14px 14px 0}.topline .top-actions{display:none}main{padding:18px 14px 64px}.panel{padding:16px;border-radius:18px}.form-grid{grid-template-columns:1fr}.pager{justify-content:center}}
@media(max-width:700px){
.page-head h1{font-size:30px}
.data-table,.data-table thead,.data-table tbody,.data-table tr,.data-table td{display:block;width:100%}
.data-table thead{display:none}
.data-table tr{border:1px solid var(--line);border-radius:14px;padding:12px;margin-bottom:10px;background:rgba(10,17,30,.55)}
.data-table td{border:0;padding:5px 0;display:block;text-align:left;overflow-wrap:anywhere}
.data-table td::before{display:block;content:attr(data-label);font-family:'JetBrains Mono',monospace;font-size:9.5px;letter-spacing:.1em;text-transform:uppercase;color:var(--dim);text-align:left;margin-bottom:3px}
.data-table td .subline{display:block;text-align:left;overflow-wrap:anywhere}
.data-table td.row-actions{display:flex;justify-content:flex-start;padding-top:10px;flex-wrap:wrap}
.data-table td.row-actions::before{display:none}
.row-actions .btn{flex:1}
.item .meta{margin-left:0;width:100%;white-space:normal}
.stat{padding:15px}.stat .value{font-size:29px}.login-card{padding:24px 18px 20px}.modal{padding:18px}
}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition-duration:.001ms!important}}
</style>
</head>
<body>
<div id="loginView" class="login-wrap">
  <div class="login-card">
    <div class="brand"><span class="glyph">H</span><span>Hold <span class="sub">Platform</span></span></div>
    <h1>Sign in to your workspace</h1>
    <p class="lead">Self-hosted device and mail security. Sign in to enroll devices, connect sources, review alerts and keep an audit record.</p>
    <form id="loginForm" autocomplete="on">
      <label for="email">Email</label>
      <input id="email" type="email" autocomplete="username" placeholder="owner@company.com" required>
      <label for="password">Password</label>
      <input id="password" type="password" autocomplete="current-password" placeholder="Your password" required>
      <button id="loginBtn" class="btn primary block" type="submit" style="margin-top:16px">Sign in</button>
      <div id="loginMsg" class="form-msg" role="alert"></div>
    </form>
    <p class="login-foot">This dashboard runs on your own server. Device and mail data stays in your database.</p>
  </div>
</div>
<div id="appView" class="app-shell hidden">
  <header class="m-head">
    <div class="brand"><span class="glyph">H</span><span>Hold <span class="sub">Platform</span></span></div>
    <button class="menu-btn" id="menuBtn" type="button" aria-label="Open menu" aria-controls="mobileMenu" aria-expanded="false">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M4 7h16M4 12h16M4 17h16"/></svg>
    </button>
  </header>
  <div class="m-backdrop hidden" id="menuBackdrop"></div>
  <nav class="mobile-menu hidden" id="mobileMenu" aria-label="Workspace menu">
    <div class="m-user"><strong id="mUserName">Account</strong><span id="mUserMail"></span></div>
    <button class="m-nav-btn" data-tab="overview" type="button">Overview</button>
    <button class="m-nav-btn" data-tab="devices" type="button">Devices</button>
    <button class="m-nav-btn" data-tab="alerts" type="button">Alerts <span class="nav-count hidden" data-alert-badge>0</span></button>
    <button class="m-nav-btn" data-tab="policy" type="button">Policy</button>
    <button class="m-nav-btn" data-tab="setup" type="button">Setup</button>
    <button class="m-nav-btn" data-tab="integrations" type="button">Integrations</button>
    <button class="m-nav-btn" data-tab="team" data-admin-only type="button">Team</button>
    <button class="m-nav-btn" data-tab="audit" data-admin-only type="button">Audit</button>
    <div class="m-logout"><button class="m-nav-btn" id="logoutBtnMobile" type="button">Sign out</button></div>
  </nav>
  <div class="shell">
    <aside class="side">
      <div class="brand"><span class="glyph">H</span><span>Hold <span class="sub">Platform</span></span></div>
      <div class="org-card">
        <div class="ol">Workspace</div>
        <div class="on" id="orgName">Loading…</div>
        <div class="os" id="orgMeta"></div>
      </div>
      <nav class="side-nav" aria-label="Workspace sections">
        <button data-tab="overview" class="on" type="button">Overview</button>
        <button data-tab="devices" type="button">Devices</button>
        <button data-tab="alerts" type="button">Alerts <span class="nav-count hidden" data-alert-badge>0</span></button>
        <button data-tab="policy" type="button">Policy</button>
        <button data-tab="setup" type="button">Setup</button>
        <button data-tab="integrations" type="button">Integrations</button>
        <button data-tab="team" data-admin-only type="button">Team</button>
        <button data-tab="audit" data-admin-only type="button">Audit</button>
      </nav>
      <div class="side-user">
        <div class="su-name" id="sideName">Account</div>
        <div class="su-mail" id="sideMail"></div>
        <button class="btn ghost" id="logoutBtn" type="button">Sign out</button>
      </div>
    </aside>
    <div class="main-wrap">
      <div class="topline">
        <div class="crumb" id="crumb">Workspace / Overview</div>
        <div class="top-actions">
          <span class="chip" id="roleChip"></span>
          <span class="small muted" id="who"></span>
          <button class="btn ghost small" id="refreshBtn" type="button">Refresh</button>
        </div>
      </div>
      <main>
        <div id="msg" class="form-msg" role="status"></div>
        <div id="page"></div>
      </main>
    </div>
  </div>
</div>
<div id="modalRoot" class="modal-root hidden" role="dialog" aria-modal="true" aria-labelledby="modalTitle">
  <div class="modal-backdrop" data-modal-close></div>
  <div class="modal" role="document">
    <div class="modal-top">
      <div class="modal-icon" id="modalIcon">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l8 3v6c0 5-3.4 8.2-8 9-4.6-.8-8-4-8-9V6l8-3z"/><path d="M12 8v5M12 16h.01"/></svg>
      </div>
      <button class="modal-x" type="button" data-modal-close aria-label="Close popup">×</button>
    </div>
    <h2 id="modalTitle"></h2>
    <p id="modalBody"></p>
    <div class="modal-actions">
      <button class="btn ghost" id="modalCancel" type="button">Cancel</button>
      <button class="btn primary" id="modalOk" type="button">Done</button>
    </div>
  </div>
</div>
<script>
const S={token:localStorage.getItem('hold_platform_token'),me:null,org:null,tab:'overview',data:{},
  pages:{devices:1,alerts:1,audit:1,users:1,mail:1,scans:1,integrations:1},
  filters:{alerts:'open'},policy:null,loading:false,loginCopy:false,enrollToken:null,lastFocus:null};

const $=s=>document.querySelector(s);
const $$=s=>Array.from(document.querySelectorAll(s));
function esc(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function fmtDate(iso){if(!iso)return '—';const d=new Date(iso);if(Number.isNaN(d.getTime()))return esc(iso);return d.toLocaleString([], {year:'numeric',month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'});}
function fmtShort(iso){if(!iso)return '—';const d=new Date(iso);if(Number.isNaN(d.getTime()))return esc(iso);return d.toLocaleDateString([], {year:'numeric',month:'short',day:'numeric'});}
function pageData(key,items){const size=8;const total=items.length;const pages=Math.max(1,Math.ceil(total/size));if(S.pages[key]>pages)S.pages[key]=pages;if(S.pages[key]<1)S.pages[key]=1;const p=S.pages[key];return {items:items.slice((p-1)*size,p*size),page:p,pages,total,size};}
function pagerHtml(key,p,total,size){if(total===0)return '';const start=(p.page-1)*size+1;const end=Math.min(total,p.page*size);const btns=[];
  btns.push('<button type="button" data-page="'+key+':'+(p.page-1)+'" '+(p.page<=1?'disabled':'')+' aria-label="Previous page">‹</button>');
  let list=[];for(let i=1;i<=p.pages;i++){if(i===1||i===p.pages||Math.abs(i-p.page)<=1)list.push(i);else if(list[list.length-1]!=='…')list.push('…');}
  list.forEach(i=>{if(i==='…')btns.push('<span>…</span>');else btns.push('<button type="button" class="'+(i===p.page?'on':'')+'" data-page="'+key+':'+i+'">'+i+'</button>');});
  btns.push('<button type="button" data-page="'+key+':'+(p.page+1)+'" '+(p.page>=p.pages?'disabled':'')+' aria-label="Next page">›</button>');
  return '<div class="pager"><div class="pager-info">Page '+p.page+' of '+p.pages+' · '+total+' total · showing '+start+'–'+end+'</div><div class="pager-btns">'+btns.join('')+'</div></div>';
}
function showFormMsg(text){const el=$('#msg');el.textContent=text;el.classList.add('show');clearTimeout(showFormMsg.t);showFormMsg.t=setTimeout(()=>el.classList.remove('show'),5000);}

function openModal({title,body,okText='Done',cancelText='Cancel',danger=false,icon='info',onOk=null,onCancel=null,autoClose=0}){
  S.lastFocus=document.activeElement;
  $('#modalTitle').textContent=title;
  $('#modalBody').textContent=body;
  const ok=$('#modalOk'),cancel=$('#modalCancel'),ic=$('#modalIcon');
  ok.textContent=okText;ok.className='btn '+(danger?'danger':'primary');
  cancel.textContent=cancelText;cancel.classList.toggle('hidden',!onCancel);
  ic.className='modal-icon'+(icon==='error'?' error':icon==='success'?' success':'');
  openModal.onOk=onOk;openModal.onCancel=onCancel;
  const root=$('#modalRoot');root.classList.remove('hidden');
  setTimeout(()=>{if(onCancel)cancel.focus();else ok.focus();},30);
  if(openModal.timer)clearTimeout(openModal.timer);
  if(autoClose){openModal.timer=setTimeout(()=>closeModal(true),autoClose);}
}
function closeModal(fromAuto){const root=$('#modalRoot');if(root.classList.contains('hidden'))return;
  if(openModal.timer)clearTimeout(openModal.timer);
  root.classList.add('hidden');
  const cb=openModal.onCancel;openModal.onOk=null;openModal.onCancel=null;
  if(fromAuto!==true&&typeof cb==='function')cb();
  if(S.lastFocus&&S.lastFocus.focus)try{S.lastFocus.focus();}catch(e){}
}
function successModal(title,body,autoClose=2800){openModal({title,body,okText:'Done',icon:'success',autoClose});}
function errorModal(title,body){openModal({title,body,okText:'Close',icon:'error'});}
function confirmModal(title,body,okText,fn){openModal({title,body,okText,cancelText:'Cancel',danger:true,icon:'info',onOk:fn});}
function closeMenu(){$('#mobileMenu').classList.add('hidden');$('#menuBackdrop').classList.add('hidden');$('#menuBtn').setAttribute('aria-expanded','false');}
function openMenu(){$('#mobileMenu').classList.remove('hidden');$('#menuBackdrop').classList.remove('hidden');$('#menuBtn').setAttribute('aria-expanded','true');}

async function api(path,opts={}){
  const headers={'Content-Type':'application/json',...(opts.headers||{})};
  if(S.token)headers.Authorization='Bearer '+S.token;
  const res=await fetch(path,{...opts,headers});
  if(res.status===401){logout(false);throw new Error('Your session ended. Sign in again.');}
  const text=await res.text();let data=null;try{data=text?JSON.parse(text):null;}catch(e){data=null;}
  if(!res.ok){let msg=(data&&(data.detail||data.message))||('Request failed ('+res.status+').');if(typeof msg!=='string')msg=JSON.stringify(msg);throw new Error(msg);}
  return data;
}

function showLogin(){closeModal();$('#appView').classList.add('hidden');$('#loginView').classList.remove('hidden');}
function logout(showMsg=true){S.token=null;S.me=null;S.org=null;S.data={};localStorage.removeItem('hold_platform_token');showLogin();if(showMsg)showFormMsg('You signed out.');}
function applyRole(){
  const role=S.me?.role||'viewer';
  $('#roleChip').textContent=role;
  $('#roleChip').className='chip '+role;
  $('#who').textContent=S.me?.email||'';
  $('#sideName').textContent=S.me?.name||S.me?.email||'Account';
  $('#sideMail').textContent=S.me?.email||'';
  $('#mUserName').textContent=S.me?.name||S.me?.email||'Account';
  $('#mUserMail').textContent=S.me?.email||'';
  const admin=['owner','admin'].includes(role);
  $$('[data-admin-only]').forEach(el=>el.classList.toggle('hidden',!admin));
}
function setTab(tab,fromMenu=false){
  if(!['overview','devices','alerts','policy','setup','integrations','team','audit'].includes(tab))tab='overview';
  if(['team','audit'].includes(tab)&&!['owner','admin'].includes(S.me?.role||''))tab='overview';
  S.tab=tab;S.loginCopy=false;
  $$('[data-tab]').forEach(b=>b.classList.toggle('on',b.getAttribute('data-tab')===tab));
  $('#crumb').textContent='Workspace / '+tab.charAt(0).toUpperCase()+tab.slice(1);
  if(fromMenu)closeMenu();else closeMenu();
  loadTab();
}
async function loadAll(){
  if(!S.token)return;
  try{
    const [meRes,orgRes]=await Promise.all([api('/api/v1/auth/me'),api('/api/v1/org')]);
    S.me=meRes.user;S.org=orgRes.org;
    $('#loginView').classList.add('hidden');$('#appView').classList.remove('hidden');
    $('#orgName').textContent=orgRes.org.name||'Workspace';
    $('#orgMeta').textContent=(orgRes.org.id||'')+(orgRes.summary?(' · '+orgRes.summary.devices+' device'+(orgRes.summary.devices===1?'':'s')+' · '+orgRes.summary.open_alerts+' open alert'+(orgRes.summary.open_alerts===1?'':'s')):'');
    applyRole();await loadTab();
  }catch(e){
    if(S.token){showLogin();$('#loginMsg').textContent=e.message;$('#loginMsg').classList.add('show');}
  }
}
async function refreshCurrent(){if(!S.token)return;try{const [meRes,orgRes]=await Promise.all([api('/api/v1/auth/me'),api('/api/v1/org')]);S.me=meRes.user;S.org=orgRes.org;$('#orgName').textContent=orgRes.org.name||'Workspace';$('#orgMeta').textContent=(orgRes.org.id||'')+(orgRes.summary?(' · '+orgRes.summary.devices+' device'+(orgRes.summary.devices===1?'':'s')+' · '+orgRes.summary.open_alerts+' open alert'+(orgRes.summary.open_alerts===1?'':'s')):'');applyRole();await loadTab();}catch(e){errorModal('Could not refresh',e.message);}}
function setPage(key,n){const p=Number(n);if(!Number.isFinite(p))return;S.pages[key]=p;renderTab();window.scrollTo({top:0,behavior:'smooth'});}
function statCard(label,value,hint,cls=''){return '<div class="stat '+cls+'"><div class="label">'+esc(label)+'</div><div class="value">'+esc(value)+'</div><div class="hint">'+esc(hint)+'</div></div>';}
function renderOverview(){
  const d=S.data, summary=d.summary||{devices:0,high_risk:0,open_alerts:0,critical_alerts:0};
  const devices=d.devices||[], alerts=d.alerts||[], scans=d.scans||[];
  const open=alerts.filter(a=>a.status==='open');
  const html='<div class="page-head"><span class="eyebrow">Workspace overview</span><h1>Good to see you, '+esc((S.me?.name||'there').split(' ')[0])+'.</h1><p>Everything Hold protects in this workspace, in one place. Enroll devices, connect mail, review alerts, and see what changed in the audit record.</p></div>'
  +'<div class="stats">'+statCard('Devices',summary.devices,'Enrolled and active','blue')+statCard('Open alerts',summary.open_alerts,summary.critical_alerts+' critical','red')+statCard('High risk devices',summary.high_risk,'Risk score 50 or more','amber')+statCard('Mail scans',scans.length,'Latest 200 checks','green')+'</div>'
  +'<div class="panel"><div class="panel-head"><div><h2>How Hold works here</h2><p class="sub">Three steps from an empty workspace to a protected one.</p></div></div><div class="steps">'
  +'<div class="step"><div class="num">1</div><strong>Enroll your devices</strong><span>Create a one-time enrollment token, then run the Hold agent on a laptop, phone or server. The device gets a token of its own.</span><div class="link-row"><button type="button" class="link-btn" data-goto="setup">Open Setup</button></div></div>'
  +'<div class="step"><div class="num">2</div><strong>Connect mail sources</strong><span>Add Google Workspace or Microsoft 365 so Hold can check mail for phishing, impersonation and dangerous attachments.</span><div class="link-row"><button type="button" class="link-btn" data-goto="setup">Connect mail</button></div></div>'
  +'<div class="step"><div class="num">3</div><strong>Send other security events</strong><span>Forward Wazuh, Suricata, Zeek, Velociraptor or OpenSearch events. Hold turns them into alerts and one audit trail.</span><div class="link-row"><button type="button" class="link-btn" data-goto="integrations">Open Integrations</button></div></div>'
  +'</div></div>'
  +'<div class="two-col"><div class="panel"><div class="panel-head"><div><h2>Recent alerts</h2><p class="sub">Newest open alerts across this workspace.</p></div><button class="btn ghost small" type="button" data-goto="alerts">View all</button></div>'
  +(open.length?'<div class="item-list">'+open.slice(0,4).map(a=>'<div class="item"><div class="head"><span class="chip '+esc(a.severity)+'">'+esc(a.severity)+'</span><strong>'+esc(a.title)+'</strong><span class="meta">'+fmtShort(a.created_at)+'</span></div><div class="body">'+esc((a.body||'').slice(0,180))+'</div></div>').join('')+'</div>':'<div class="empty"><strong>No open alerts</strong>Nothing needs your attention right now.</div>')
  +'</div><div class="panel"><div class="panel-head"><div><h2>Latest devices</h2><p class="sub">Devices seen recently in this workspace.</p></div><button class="btn ghost small" type="button" data-goto="devices">View all</button></div>'
  +(devices.length?'<div class="item-list">'+devices.slice(0,4).map(x=>'<div class="item"><div class="head"><strong>'+esc(x.name||x.device_id)+'</strong><span class="chip '+((x.risk_score||0)>=50?'high':'low')+'">risk '+esc(x.risk_score||0)+'</span></div><div class="body">'+esc(x.platform||'unknown platform')+' · '+(x.last_seen_at?'Last seen '+fmtShort(x.last_seen_at):'Never checked in')+'</div></div>').join('')+'</div>':'<div class="empty"><strong>No devices enrolled yet</strong>Create an enrollment token in Setup, then run the agent on a device.<br><button class="btn primary small" type="button" data-goto="setup">Open Setup</button></div>')
  +'</div></div>'
  +'<div class="panel"><div class="panel-head"><div><h2>At a glance</h2><p class="sub">Workspace details and current state.</p></div></div><div class="source-guide"><div><strong>Workspace ID</strong>'+esc(S.org?.id||'—')+'</div><div><strong>Your role</strong>'+esc(S.me?.role||'—')+'</div><div><strong>Signed in as</strong>'+esc(S.me?.email||'—')+'</div><div><strong>Devices / open alerts</strong>'+esc(summary.devices)+' / '+esc(summary.open_alerts)+'</div></div></div>';
  $('#page').innerHTML=html;
}

function filteredDevices(){
  const q=(S.filters.devices||'').trim().toLowerCase();
  const items=S.data.devices||[];
  if(!q)return items;
  return items.filter(d=>[d.name,d.device_id,d.platform,d.os_version,d.agent_version].some(v=>String(v||'').toLowerCase().includes(q)));
}
function renderDevices(){
  const admin=['owner','admin'].includes(S.me?.role||'');
  const items=filteredDevices(), p=pageData('devices',items);
  let body='';
  if(!items.length){body='<div class="empty"><strong>No devices found</strong>'+((S.data.devices||[]).length?'Try another search.':'Enroll a device from Setup to see it here.')+'</div>';}
  else{
    body='<div class="table-wrap"><table class="data-table"><thead><tr><th>Device</th><th>Platform</th><th>Agent</th><th>Risk</th><th>Status</th><th>Last seen</th><th style="text-align:right">Actions</th></tr></thead><tbody>'+p.items.map(d=>'<tr>'
    +'<td data-label="Device"><span class="strong">'+esc(d.name||d.device_id)+'</span><span class="subline mono">'+esc(d.device_id)+'</span></td>'
    +'<td data-label="Platform">'+esc(d.platform||'—')+'<span class="subline">'+esc(d.os_version||'')+'</span></td>'
    +'<td data-label="Agent">'+esc(d.agent_version||'—')+'</td>'
    +'<td data-label="Risk"><span class="chip '+(d.risk_score>=50?'high':(d.risk_score>0?'medium':'low'))+'">'+esc(d.risk_score??0)+'</span></td>'
    +'<td data-label="Status"><span class="chip ok">'+esc(d.status||'active')+'</span></td>'
    +'<td data-label="Last seen">'+fmtShort(d.last_seen_at)+'</td>'
    +'<td data-label="Actions" class="row-actions"><button class="btn small ghost" type="button" data-action="device-reports" data-id="'+esc(d.device_id)+'">Reports</button>'+(admin?'<button class="btn small danger" type="button" data-action="delete-device" data-id="'+esc(d.device_id)+'" data-name="'+esc(d.name||d.device_id)+'">Remove</button>':'')+'</td></tr>').join('')+'</tbody></table></div>'+pagerHtml('devices',p,p.total,p.size);
  }
  $('#page').innerHTML='<div class="page-head"><span class="eyebrow">Endpoint coverage</span><h1>Devices</h1><p>Every laptop, phone and server reporting to this workspace. Remove a device to stop its token; its past reports and alerts stay in the record.</p></div>'
  +'<div class="panel"><div class="toolbar"><div class="search"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg><input id="deviceSearch" type="search" placeholder="Search name, ID or platform" value="'+esc(S.filters.devices||'')+'"></div><span class="list-count">'+items.length+' of '+(S.data.devices||[]).length+' devices</span></div>'+body+'</div>';
}

function alertItems(){
  const status=S.filters.alerts||'open';
  const q=(S.filters.alertQuery||'').trim().toLowerCase();
  return (S.data.alerts||[]).filter(a=>{
    if(status!=='all'&&a.status!==status)return false;
    if(q&&![a.title,a.body,a.severity].some(v=>String(v||'').toLowerCase().includes(q)))return false;
    return true;
  });
}
function renderAlerts(){
  const canAct=['owner','admin','analyst'].includes(S.me?.role||'');
  const all=S.data.alerts||[], open=all.filter(a=>a.status==='open').length;
  const items=alertItems(), p=pageData('alerts',items);
  const f=S.filters.alerts||'open';
  let body='';
  if(!items.length){body='<div class="empty"><strong>No alerts in this view</strong>'+((all.length)?'Try another filter or search.':'Nothing has been flagged in this workspace yet.')+'</div>';}
  else{
    body='<div class="item-list">'+p.items.map(a=>'<div class="item alert-item"><div class="title-row"><span class="chip '+esc(a.severity)+'">'+esc(a.severity)+'</span><span class="chip '+esc(a.status)+'">'+esc(a.status)+'</span><strong>'+esc(a.title)+'</strong><span class="meta">'+fmtDate(a.created_at)+'</span></div><div class="body">'+esc(a.body||'No further detail.')+'</div><div class="actions">'
    +'<button class="btn small ghost" type="button" data-action="alert-detail" data-id="'+esc(a.id)+'">Details</button>'
    +(canAct&&a.status==='open'?'<button class="btn small primary" type="button" data-action="resolve-alert" data-id="'+esc(a.id)+'">Mark resolved</button>':'')
    +(canAct?'<button class="btn small danger" type="button" data-action="delete-alert" data-id="'+esc(a.id)+'" data-title="'+esc(a.title)+'">Delete</button>':'')
    +'</div></div>').join('')+'</div>'+pagerHtml('alerts',p,p.total,p.size);
  }
  $('#page').innerHTML='<div class="page-head"><span class="eyebrow">Findings needing a decision</span><h1>Alerts</h1><p>Hold alerts come from device reports and mail checks. Mark an alert resolved when you have handled it. Delete removes it from the list and writes a record in the audit log.</p></div>'
  +'<div class="panel"><div class="toolbar"><div class="filter-row"><button type="button" class="filter-btn '+(f==='open'?'on':'')+'" data-alert-filter="open">Open'+(open?' ('+open+')':'')+'</button><button type="button" class="filter-btn '+(f==='resolved'?'on':'')+'" data-alert-filter="resolved">Resolved</button><button type="button" class="filter-btn '+(f==='all'?'on':'')+'" data-alert-filter="all">All</button></div><div class="search"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg><input id="alertSearch" type="search" placeholder="Search alerts" value="'+esc(S.filters.alertQuery||'')+'"></div></div>'+body+'</div>';
}

function policyFormHtml(pol){
  const s=pol.settings||{}, admin=['owner','admin'].includes(S.me?.role||''), dis=admin?'':'disabled';
  const sw=(key,title,desc)=>'<label class="switch"><div class="sl"><strong>'+esc(title)+'</strong><span>'+esc(desc)+'</span></div><input type="checkbox" data-policy="'+key+'" '+(s[key]?'checked':'')+' '+dis+'></label>';
  return '<div class="page-head"><span class="eyebrow">Device behaviour</span><h1>Policy</h1><p>Set what every enrolled device checks and reports. Devices pick up a new policy version on their next check-in.</p></div>'
  +'<div class="panel"><div class="panel-head"><div><h2>Endpoint policy</h2><p class="sub">Version '+esc(pol.version||1)+' · updated '+fmtDate(pol.updated_at)+'</p></div></div>'
  +(admin?'':'<div class="policy-note">Only owners and admins can change policy. You can read the current settings.</div>')
  +'<form id="policyForm">'
  +sw('scan_files','Scan new and changed files','Check files against local ClamAV, YARA rules and file hashes.')
  +sw('clamav','Use ClamAV','Run the local antivirus engine on eligible files.')
  +sw('yara','Use YARA rules','Match files and memory against Hold rule sets.')
  +sw('file_upload','Upload suspicious files','Send flagged samples to this server for deeper review. Off by default to protect private data.')
  +sw('check_installed_apps','Report installed apps','List installed applications and versions during device checks.')
  +sw('sms_module','SMS checks on phones','Let the Hold phone app check incoming text messages.')
  +sw('quarantine_mail','Move held mail to quarantine','Move HOLD mail into the quarantine folder when the mailbox provider allows it.')
  +sw('allow_sideload','Allow sideloaded Android apps','Permit apps installed outside the official store on managed Android devices.')
  +sw('block_unknown_sources','Flag unknown app sources','Raise a finding when an app comes from an unknown source.')
  +'<label for="reportInterval">Report interval (minutes)</label><input id="reportInterval" type="number" min="1" max="1440" value="'+esc(s.report_interval_minutes??60)+'" '+dis+' style="max-width:220px">'
  +(admin?'<div class="form-actions"><button class="btn primary" type="submit">Save policy</button><button class="btn ghost" type="button" id="policyReset">Reset changes</button></div>':'')
  +'</form></div>';
}
function renderPolicy(){
  const pol=S.data.policy||{settings:{},version:1};
  $('#page').innerHTML=policyFormHtml(pol);
}
async function savePolicy(e){
  e.preventDefault();
  const settings={};
  $$('[data-policy]').forEach(el=>{settings[el.getAttribute('data-policy')]=el.checked;});
  const interval=Number($('#reportInterval')?.value||60);
  settings.report_interval_minutes=interval;
  try{
    const res=await api('/api/v1/policy',{method:'PUT',body:JSON.stringify({settings})});
    S.data.policy=res.policy;renderPolicy();successModal('Policy saved','Version '+res.policy.version+' is now active. Devices will get it on their next check-in.');
  }catch(err){errorModal('Policy not saved',err.message);}
}
function renderSetup(){
  const admin=['owner','admin'].includes(S.me?.role||'');
  const conns=S.data.connections||[], scans=S.data.scans||[];
  const tokenBox=S.enrollToken?'<div class="token-box" id="enrollTokenBox"><div class="tl">Enrollment token · shown once</div><div class="token-value" id="enrollTokenValue">'+esc(S.enrollToken.token)+'</div><div class="token-actions"><button class="btn primary small" type="button" data-action="copy-enroll">Copy token</button><span class="small dim">Expires '+fmtDate(S.enrollToken.expires_at)+'</span></div></div>':'';
  let connHtml='';
  if(!conns.length){connHtml='<div class="empty"><strong>No mail sources connected</strong>Add Google Workspace or Microsoft 365 above to start checking mail.</div>';}
  else{
    connHtml='<div class="table-wrap"><table class="data-table"><thead><tr><th>Source</th><th>Mailbox</th><th>Provider</th><th>Quarantine</th><th>Last scan</th><th style="text-align:right">Actions</th></tr></thead><tbody>'+conns.map(c=>'<tr>'
    +'<td data-label="Source"><span class="strong">'+esc(c.name||c.provider)+'</span></td><td data-label="Mailbox">'+esc(c.mailbox||'—')+'</td><td data-label="Provider">'+esc(c.provider)+'</td><td data-label="Quarantine">'+(c.quarantine?'<span class="chip high">on</span>':'<span class="chip">off</span>')+'</td><td data-label="Last scan">'+fmtDate(c.last_scan_at)+'</td>'
    +'<td data-label="Actions" class="row-actions">'+(admin||['analyst'].includes(S.me?.role||'')?'<button class="btn small primary" type="button" data-action="scan-mail" data-id="'+esc(c.id)+'" data-name="'+esc(c.mailbox||c.name||c.provider)+'">Scan 20 latest</button>':'')+(admin?'<button class="btn small danger" type="button" data-action="delete-mail" data-id="'+esc(c.id)+'" data-name="'+esc(c.mailbox||c.name||c.provider)+'">Remove</button>':'')+'</td></tr>').join('')+'</tbody></table></div>';
  }
  const sp=pageData('scans',scans);
  let scanHtml='';
  if(!scans.length){scanHtml='<div class="empty"><strong>No mail scans yet</strong>Run a scan on a connected mailbox to see results here.</div>';}
  else{
    scanHtml='<div class="table-wrap"><table class="data-table"><thead><tr><th>Verdict</th><th>Subject</th><th>Sender</th><th>Action</th><th>Checked</th></tr></thead><tbody>'+sp.items.map(x=>'<tr><td data-label="Verdict"><span class="chip '+esc(x.verdict)+'">'+esc(x.verdict)+'</span></td><td data-label="Subject"><span class="strong">'+esc(x.subject||'(no subject)')+'</span></td><td data-label="Sender">'+esc(x.sender||'—')+'</td><td data-label="Action">'+esc(x.action||'none')+'</td><td data-label="Checked">'+fmtDate(x.created_at)+'</td></tr>').join('')+'</tbody></table></div>'+pagerHtml('scans',sp,sp.total,sp.size);
  }
  $('#page').innerHTML='<div class="page-head"><span class="eyebrow">Get Hold working</span><h1>Setup</h1><p>Enroll devices and connect mail. Each section is separate: use what fits this workspace today and add the rest later.</p></div>'
  +'<div class="panel"><div class="panel-head"><div><h2>1. Enroll a device</h2><p class="sub">Create a one-time token. Paste it into the Hold agent on the device. Tokens expire and can only be used once.</p></div></div>'
  +(admin?'<form id="enrollForm"><div class="form-grid"><div><label for="enrollLabel">Device label (optional)</label><input id="enrollLabel" type="text" placeholder="Finance laptop — Ada" maxlength="200"></div><div><label for="enrollMinutes">Valid for</label><select id="enrollMinutes"><option value="60">1 hour</option><option value="480">8 hours</option><option value="1440">24 hours</option><option value="10080">7 days</option></select></div></div><div class="form-actions"><button class="btn primary" type="submit">Create enrollment token</button></div></form>'+tokenBox:'<div class="policy-note">Only owners and admins can create enrollment tokens.</div>')
  +'<details class="guide"><summary>How to enroll a device</summary><div class="guide-body"><p>Download the Hold agent for Windows, macOS, Linux or Android from your Hold site. Open the agent, choose <strong>Enroll this device</strong>, and paste the token from this page.</p><ul><li>The agent sends its platform, version and first check-in.</li><li>The device appears under Devices with its own risk score.</li><li>You can remove a device at any time. Its token stops working.</li></ul></div></details></div>'
  +'<div class="panel"><div class="panel-head"><div><h2>2. Connect a mail source</h2><p class="sub">Hold reads mail from Google Workspace or Microsoft 365 with an admin-created app, checks each message, and records the verdict. Mail is not deleted.</p></div></div>'
  +(admin?'<form id="mailForm"><div class="form-grid"><div class="full"><label for="mailProvider">Mail provider</label><select id="mailProvider"><option value="google">Google Workspace (Gmail)</option><option value="microsoft">Microsoft 365 (Outlook)</option></select></div><div><label for="mailName">Source name (optional)</label><input id="mailName" type="text" placeholder="Support inbox" maxlength="120"></div><div><label for="mailbox">Mailbox to check</label><input id="mailbox" type="email" placeholder="support@company.com" required></div>'
  +'<div class="full" data-provider="google"><label for="mailSubject">Admin mailbox for delegated access</label><input id="mailSubject" type="email" placeholder="admin@company.com"><span class="small dim">Must be a Google Workspace super-admin mailbox.</span></div>'
  +'<div class="full" data-provider="google"><label for="mailServiceAccount">Service account JSON key</label><textarea id="mailServiceAccount" placeholder=\'{"type":"service_account","client_email":"...","private_key":"-----BEGIN PRIVATE KEY-----..."}\'></textarea><span class="small dim">Create a Google Cloud service account, enable domain-wide delegation, and allow scope https://www.googleapis.com/auth/gmail.modify or gmail.readonly.</span></div>'
  +'<div data-provider="microsoft"><label for="mailTenant">Directory (tenant) ID</label><input id="mailTenant" type="text" placeholder="00000000-0000-0000-0000-000000000000"></div>'
  +'<div data-provider="microsoft"><label for="mailClient">Application (client) ID</label><input id="mailClient" type="text" placeholder="00000000-0000-0000-0000-000000000000"></div>'
  +'<div class="full" data-provider="microsoft"><label for="mailSecret">Client secret</label><input id="mailSecret" type="password" autocomplete="new-password" placeholder="Client secret value"></div>'
  +'<div class="full"><label class="switch" style="border:0;padding:6px 0"><div class="sl"><strong>Quarantine HOLD mail</strong><span>Move messages Hold rejects into the quarantine folder. Off keeps mail in place.</span></div><input type="checkbox" id="mailQuarantine"></label></div></div><div class="form-actions"><button class="btn primary" type="submit">Connect mailbox</button></div></form>':'<div class="policy-note">Only owners and admins can connect mail sources.</div>')
  +'<details class="guide"><summary>Google Workspace setup steps</summary><div class="guide-body"><p>1. In Google Cloud Console, create a project and enable the Gmail API.<br>2. Create a service account and download its JSON key.<br>3. In Google Admin Console, open Security → API controls → Domain-wide delegation and add the service account client ID with scope <code>https://www.googleapis.com/auth/gmail.modify</code>.<br>4. Paste the JSON key and the super-admin email above.</p><p>Hold checks the mailbox you name and writes the verdict here. It reads at most 20 messages per scan.</p></div></details>'
  +'<details class="guide"><summary>Microsoft 365 setup steps</summary><div class="guide-body"><p>1. In Microsoft Entra admin center, register an app and copy the tenant ID and client ID.<br>2. Create a client secret.<br>3. Add application permission <code>Mail.ReadWrite</code> (or <code>Mail.Read</code>) and grant admin consent.<br>4. Paste the values above and connect.</p><p>The mailbox must be an Exchange Online mailbox in the same tenant.</p></div></details>'
  +'<div class="section-title">Connected mail sources</div>'+connHtml+'</div>'
  +'<div class="panel"><div class="panel-head"><div><h2>Mail scan history</h2><p class="sub">Latest checks across every connected mailbox. Each page shows 8 results.</p></div></div>'+scanHtml+'</div>';
  toggleMailFields();
}
function toggleMailFields(){
  const provider=$('#mailProvider')?.value||'google';
  $$('[data-provider]').forEach(el=>el.classList.toggle('hidden',el.getAttribute('data-provider')!==provider));
}
async function submitEnroll(e){
  e.preventDefault();
  const label=$('#enrollLabel')?.value.trim()||'';
  const minutes=Number($('#enrollMinutes')?.value||60);
  try{
    const res=await api('/api/v1/enrollment-tokens',{method:'POST',body:JSON.stringify({label,expires_minutes:minutes})});
    S.enrollToken=res;renderSetup();
    setTimeout(()=>{const box=$('#enrollTokenBox');if(box)box.scrollIntoView({behavior:'smooth',block:'center'});},50);
  }catch(err){errorModal('Token not created',err.message);}
}
function copyText(text,okTitle,okBody){
  const done=()=>successModal(okTitle,okBody,2200);
  if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(text).then(done).catch(()=>fallbackCopy(text,done));}
  else fallbackCopy(text,done);
}
function fallbackCopy(text,done){const ta=document.createElement('textarea');ta.value=text;ta.style.position='fixed';ta.style.opacity='0';document.body.appendChild(ta);ta.select();try{document.execCommand('copy');done();}catch(e){errorModal('Could not copy','Select the value and copy it by hand.');}document.body.removeChild(ta);}
async function submitMail(e){
  e.preventDefault();
  const provider=$('#mailProvider').value;
  const name=$('#mailName').value.trim();
  const mailbox=$('#mailbox').value.trim();
  const quarantine=$('#mailQuarantine').checked;
  let config={};
  if(provider==='google'){
    const raw=$('#mailServiceAccount').value.trim();
    if(!raw){errorModal('Service account missing','Paste the service account JSON key to connect Google Workspace.');return;}
    let acct;try{acct=JSON.parse(raw);}catch(err){errorModal('JSON key is invalid','Paste the full JSON key file from Google Cloud.');return;}
    config={service_account:acct,subject:$('#mailSubject').value.trim()||mailbox};
  }else{
    config={tenant_id:$('#mailTenant').value.trim(),client_id:$('#mailClient').value.trim(),client_secret:$('#mailSecret').value};
  }
  const btn=e.target.querySelector('button[type=submit]');if(btn){btn.disabled=true;btn.textContent='Connecting…';}
  try{
    await api('/api/v1/mail/connections',{method:'POST',body:JSON.stringify({provider,name,mailbox,config,quarantine})});
    e.target.reset();S.data.connections=await api('/api/v1/mail/connections').then(r=>r.connections||[]);
    renderSetup();successModal('Mailbox connected',mailbox+' is ready. Use Scan 20 latest to check messages.');
  }catch(err){if(btn){btn.disabled=false;btn.textContent='Connect mailbox';}errorModal('Mailbox not connected',err.message);}
}
async function scanMail(id,name){
  openModal({title:'Scanning mail',body:'Checking the 20 latest messages in '+name+'. This can take a moment.',okText:'Please wait',icon:'info'});
  $('#modalOk').disabled=true;$('#modalCancel').classList.add('hidden');
  try{
    const res=await api('/api/v1/mail/connections/'+encodeURIComponent(id)+'/scan',{method:'POST',body:JSON.stringify({limit:20})});
    const c=res.counts||{};
    const [conns,scans]=await Promise.all([api('/api/v1/mail/connections'),api('/api/v1/mail/scans')]);
    S.data.connections=conns.connections||[];S.data.scans=scans.scans||[];
    closeModal(true);$('#modalOk').disabled=false;renderSetup();
    successModal('Scan finished',(c.scanned||0)+' messages checked · '+(c.hold||0)+' HOLD · '+(c.check||0)+' CHECK · '+(c.ok||0)+' OK'+(c.errors?(' · '+c.errors+' errors'):''));
  }catch(err){$('#modalOk').disabled=false;$('#modalCancel').classList.remove('hidden');closeModal(true);errorModal('Scan failed',err.message);}
}
const INT_KINDS={
  webhook:{label:'Generic webhook',desc:'Any script or tool can send a JSON event. Hold turns each event into an alert, so you do not have to build a separate alert inbox.'},
  wazuh:{label:'Wazuh',desc:'Forward Wazuh manager alerts. Hold keeps the rule level, agent name and description as an alert.'},
  velociraptor:{label:'Velociraptor',desc:'Forward hunt or monitoring results from Velociraptor.'},
  suricata:{label:'Suricata',desc:'Forward EVE JSON alerts from Suricata. Hold maps signature, source and destination.'},
  zeek:{label:'Zeek',desc:'Forward Zeek notice.log records and keep network findings in one place.'},
  opensearch:{label:'OpenSearch',desc:'Pull matching records from an OpenSearch or Elasticsearch index on demand.'}
};
function renderIntegrations(){
  const admin=['owner','admin'].includes(S.me?.role||'');
  const items=S.data.integrations||[], p=pageData('integrations',items);
  const base=location.origin;
  const tokenBox=S.newIntegrationToken?'<div class="token-box" id="integrationTokenBox"><div class="tl">Integration token · shown once · copy it now</div><div class="token-value" id="integrationTokenValue">'+esc(S.newIntegrationToken.token)+'</div><div class="token-actions"><button class="btn primary small" type="button" data-action="copy-integration-token">Copy token</button><button class="btn ghost small" type="button" data-action="copy-integration-curl">Copy curl example</button><span class="small dim">Endpoint: '+esc(base)+'/api/v1/integrations/'+esc(S.newIntegrationToken.id)+'/ingest</span></div></div>':'';
  let list='';
  if(!items.length){list='<div class="empty"><strong>No integrations yet</strong>Create one above to get a private token and an ingest web address.</div>';}
  else{
    list='<div class="item-list">'+p.items.map(i=>'<div class="item"><div class="head"><span class="chip owner">'+esc(i.kind)+'</span><strong>'+esc(i.name||i.kind)+'</strong><span class="meta">'+esc(i.event_count||0)+' events · last '+(i.last_event_at?fmtShort(i.last_event_at):'never')+'</span></div>'
    +'<div class="code-line">POST '+esc(base)+'/api/v1/integrations/'+esc(i.id)+'/ingest</div>'
    +'<div class="body">'+(INT_KINDS[i.kind]?.desc||'')+'</div>'
    +'<div class="actions">'+(i.kind==='opensearch'&&admin?'<button class="btn small primary" type="button" data-action="scan-integration" data-id="'+esc(i.id)+'" data-name="'+esc(i.name||i.kind)+'">Fetch now</button>':'')+(admin?'<button class="btn small danger" type="button" data-action="delete-integration" data-id="'+esc(i.id)+'" data-name="'+esc(i.name||i.kind)+'">Delete</button>':'')+'</div></div>').join('')+'</div>'+pagerHtml('integrations',p,p.total,p.size);
  }
  const kindOptions=Object.keys(INT_KINDS).map(k=>'<option value="'+k+'">'+esc(INT_KINDS[k].label)+'</option>').join('');
  $('#page').innerHTML='<div class="page-head"><span class="eyebrow">Connect your other tools</span><h1>Integrations</h1><p>Your security tools already detect things. Integrations send those events to Hold so you get alerts, one timeline and an audit record without checking five consoles.</p></div>'
  +'<div class="panel"><div class="panel-head"><div><h2>What an integration does</h2><p class="sub">One integration gives one tool a private address and token. The tool sends events there. Hold reads them and raises an alert when the event matters.</p></div></div>'
  +'<div class="source-guide">'+Object.keys(INT_KINDS).map(k=>'<div><strong>'+esc(INT_KINDS[k].label)+'</strong>'+esc(INT_KINDS[k].desc)+'</div>').join('')+'</div>'
  +'<details class="guide"><summary>How to use a generic webhook (any tool or script)</summary><div class="guide-body"><p>A generic webhook is simply a private web address that accepts JSON. It is not a Slack or Teams webhook. Create a webhook integration, copy its token, then POST JSON to its address.</p>'
  +'<pre class="code-block">curl -X POST '+esc(base)+'/api/v1/integrations/INTEGRATION_ID/ingest \\\n  -H "Authorization: Bearer hx_int_..." \\\n  -H "Content-Type: application/json" \\\n  -d \'{"title":"New admin added","severity":"high","body":"User ada@company.com was added as an admin","host":"dc-01"}\'</pre>'
  +'<p>Fields Hold uses: <code>title</code> (or <code>message</code>), <code>severity</code> (critical, high, medium, low), <code>body</code> and <code>host</code>. You can also POST a list of events or use NDJSON.</p>'
  +'<p><strong>How this helps:</strong> your script only sends one HTTP request. Hold stores the event, creates an alert for review and records it in the audit log.</p></div></details>'
  +'<details class="guide"><summary>How to connect Wazuh, Suricata, Zeek or Velociraptor</summary><div class="guide-body"><ul>'
  +'<li><strong>Wazuh:</strong> add an integration script or forwarder that sends each alert JSON to <code>/api/v1/integrations/ID/ingest</code> with the integration token in <code>Authorization: Bearer ...</code>.</li>'
  +'<li><strong>Suricata:</strong> forward selected EVE JSON alert lines from <code>eve.json</code> (NDJSON is accepted).</li>'
  +'<li><strong>Zeek:</strong> send notice records from <code>notice.log</code> as JSON.</li>'
  +'<li><strong>Velociraptor:</strong> run a hunt or monitoring query that POSTs result rows to the ingest address.</li>'
  +'<li><strong>OpenSearch:</strong> enter the cluster URL, index pattern and optional username or API key. Use <strong>Fetch now</strong> to pull the latest matches.</li>'
  +'</ul><p>Each tool gets its own integration and token. Delete the integration to stop that tool at once.</p></div></details></div>'
  +'<div class="panel"><div class="panel-head"><div><h2>Create an integration</h2><p class="sub">Pick the tool, give it a name, and Hold generates a token. The token is shown once.</p></div></div>'
  +(admin?'<form id="integrationForm"><div class="form-grid"><div><label for="intKind">Tool</label><select id="intKind">'+kindOptions+'</select></div><div><label for="intName">Name (optional)</label><input id="intName" type="text" placeholder="HQ Wazuh manager" maxlength="120"></div>'
  +'<div data-int-config="opensearch"><label for="intUrl">OpenSearch URL</label><input id="intUrl" type="url" placeholder="https://opensearch.company.com"></div>'
  +'<div data-int-config="opensearch"><label for="intIndex">Index pattern</label><input id="intIndex" type="text" placeholder="logs-*"></div>'
  +'<div data-int-config="opensearch"><label for="intUser">Username (optional)</label><input id="intUser" type="text" autocomplete="off"></div>'
  +'<div data-int-config="opensearch"><label for="intPass">Password (optional)</label><input id="intPass" type="password" autocomplete="new-password"></div>'
  +'<div data-int-config="opensearch"><label for="intQuery">Query (optional)</label><input id="intQuery" type="text" placeholder="*"></div>'
  +'</div><div class="form-actions"><button class="btn primary" type="submit">Create integration</button></div></form>'+tokenBox:'<div class="policy-note">Only owners and admins can create or delete integrations.</div>')
  +'<div class="section-title">Active integrations</div>'+list+'</div>';
  toggleIntegrationFields();
}
function toggleIntegrationFields(){
  const kind=$('#intKind')?.value||'webhook';
  $$('[data-int-config]').forEach(el=>el.classList.toggle('hidden',el.getAttribute('data-int-config')!==kind));
}
async function submitIntegration(e){
  e.preventDefault();
  const kind=$('#intKind').value;
  const name=$('#intName').value.trim();
  let config={};
  if(kind==='opensearch'){
    config={url:$('#intUrl').value.trim(),index:$('#intIndex').value.trim()||'logs-*',query:$('#intQuery').value.trim()||'*'};
    if($('#intUser').value.trim()){config.username=$('#intUser').value.trim();config.password=$('#intPass').value;}
  }
  const btn=e.target.querySelector('button[type=submit]');if(btn){btn.disabled=true;btn.textContent='Creating…';}
  try{
    const res=await api('/api/v1/integrations',{method:'POST',body:JSON.stringify({kind,name,config})});
    S.newIntegrationToken=res.integration;
    S.data.integrations=await api('/api/v1/integrations').then(r=>r.integrations||[]);
    renderIntegrations();
    setTimeout(()=>{const box=$('#integrationTokenBox');if(box)box.scrollIntoView({behavior:'smooth',block:'center'});},50);
  }catch(err){if(btn){btn.disabled=false;btn.textContent='Create integration';}errorModal('Integration not created',err.message);}
}
async function scanIntegration(id,name){
  openModal({title:'Fetching events',body:'Pulling the latest matching records from OpenSearch for '+name+'.',okText:'Please wait',icon:'info'});
  $('#modalOk').disabled=true;$('#modalCancel').classList.add('hidden');
  try{
    const res=await api('/api/v1/integrations/'+encodeURIComponent(id)+'/scan',{method:'POST',body:JSON.stringify({})});
    S.data.integrations=await api('/api/v1/integrations').then(r=>r.integrations||[]);
    closeModal(true);$('#modalOk').disabled=false;renderIntegrations();
    successModal('Fetch finished',(res.received||0)+' events received from OpenSearch.');
  }catch(err){$('#modalOk').disabled=false;$('#modalCancel').classList.remove('hidden');closeModal(true);errorModal('Fetch failed',err.message);}
}

function renderTeam(){
  const admin=['owner','admin'].includes(S.me?.role||'');
  const users=S.data.users||[], p=pageData('users',users);
  let table='';
  if(!users.length){table='<div class="empty"><strong>No team members yet</strong>Add a teammate above.</div>';}
  else{
    table='<div class="table-wrap"><table class="data-table"><thead><tr><th>Member</th><th>Role</th><th>Status</th><th>Added</th><th style="text-align:right">Actions</th></tr></thead><tbody>'+p.items.map(u=>'<tr>'
    +'<td data-label="Member"><span class="strong">'+esc(u.name||'—')+'</span><span class="subline">'+esc(u.email)+'</span></td>'
    +'<td data-label="Role"><span class="chip '+esc(u.role)+'">'+esc(u.role)+'</span></td>'
    +'<td data-label="Status">'+(u.active?'<span class="chip ok">active</span>':'<span class="chip">removed</span>')+'</td>'
    +'<td data-label="Added">'+fmtShort(u.created_at)+'</td>'
    +'<td data-label="Actions" class="row-actions">'+(admin&&u.active&&u.id!==S.me?.id?'<button class="btn small danger" type="button" data-action="delete-user" data-id="'+esc(u.id)+'" data-name="'+esc(u.name||u.email)+'">Remove</button>':'<span class="small dim">'+(u.id===S.me?.id?'You':'—')+'</span>')+'</td></tr>').join('')+'</tbody></table></div>'+pagerHtml('users',p,p.total,p.size);
  }
  $('#page').innerHTML='<div class="page-head"><span class="eyebrow">People with access</span><h1>Team</h1><p>Owners and admins manage policy, integrations, mailboxes and team members. Analysts can resolve alerts and run scans. Viewers can read everything.</p></div>'
  +'<div class="panel"><div class="panel-head"><div><h2>Add a team member</h2><p class="sub">They sign in with this email and the password you set. Ask them to change it after their first sign-in.</p></div></div>'
  +(admin?'<form id="userForm"><div class="form-grid"><div><label for="userName">Full name</label><input id="userName" type="text" placeholder="Ada Okafor" maxlength="120"></div><div><label for="userEmail">Work email</label><input id="userEmail" type="email" placeholder="ada@company.com" required></div><div><label for="userRole">Role</label><select id="userRole"><option value="viewer">Viewer</option><option value="analyst">Analyst</option><option value="admin">Admin</option><option value="owner">Owner</option></select></div><div><label for="userPassword">Temporary password</label><input id="userPassword" type="password" autocomplete="new-password" placeholder="At least 10 characters" minlength="10" required></div></div><div class="form-actions"><button class="btn primary" type="submit">Add member</button></div></form>':'<div class="policy-note">Only owners and admins can add or remove team members.</div>')
  +'<div class="section-title">Workspace members</div>'+table+'</div>';
}
async function submitUser(e){
  e.preventDefault();
  const payload={name:$('#userName').value.trim(),email:$('#userEmail').value.trim(),role:$('#userRole').value,password:$('#userPassword').value};
  const btn=e.target.querySelector('button[type=submit]');if(btn){btn.disabled=true;btn.textContent='Adding…';}
  try{
    await api('/api/v1/users',{method:'POST',body:JSON.stringify(payload)});
    e.target.reset();S.pages.users=1;S.data.users=await api('/api/v1/users').then(r=>r.users||[]);renderTeam();
    successModal('Member added',payload.email+' can now sign in as '+payload.role+'.');
  }catch(err){if(btn){btn.disabled=false;btn.textContent='Add member';}errorModal('Member not added',err.message);}
}

const AUDIT_LABELS={'auth.login':'Signed in','org.created':'Workspace created','user.created':'Team member added','user.removed':'Team member removed','enrollment_token.created':'Enrollment token created','device.removed':'Device removed','device.enrolled.via_token':'Device enrolled','alert.resolved':'Alert resolved','alert.deleted':'Alert deleted','policy.updated':'Policy updated','mail.connection.created':'Mailbox connected','mail.connection.disabled':'Mailbox removed','mail.scan.message':'Mail message checked','mail.scan.finished':'Mail scan finished','integration.created':'Integration created','integration.disabled':'Integration removed','integration.events_ingested':'Integration events received','backup.exported':'Backup exported'};
function auditLabel(a){return AUDIT_LABELS[a]||a;}
function renderAudit(){
  const res=S.data.auditRes||{audit:[],total:0,limit:10,offset:0};
  const rows=res.audit||[], size=res.limit||10;
  const total=res.total||0, pages=Math.max(1,Math.ceil(total/size)), page=S.pages.audit=Math.min(Math.max(1,S.pages.audit||1),pages);
  let body='';
  if(!rows.length){body='<div class="empty"><strong>No audit records yet</strong>Actions in the workspace will appear here.</div>';}
  else{
    body='<div class="table-wrap"><table class="data-table"><thead><tr><th>When</th><th>Who</th><th>Action</th><th>Target</th><th style="text-align:right">Detail</th></tr></thead><tbody>'+rows.map(a=>'<tr>'
    +'<td data-label="When">'+fmtDate(a.created_at)+'</td>'
    +'<td data-label="Who"><span class="strong">'+esc(a.actor_id||a.actor_type||'system')+'</span><span class="subline">'+esc(a.actor_type||'')+(a.ip?' · '+esc(a.ip):'')+'</span></td>'
    +'<td data-label="Action">'+esc(auditLabel(a.action))+'<span class="subline mono">'+esc(a.action||'')+'</span></td>'
    +'<td data-label="Target"><span class="mono small">'+esc(a.target||'—')+'</span></td>'
    +'<td data-label="Detail" class="row-actions"><button class="btn small ghost" type="button" data-action="audit-detail" data-id="'+esc(a.id)+'">View</button></td></tr>').join('')+'</tbody></table></div>'
    +'<div class="pager"><div class="pager-info">Page '+page+' of '+pages+' · '+total+' total · showing '+((page-1)*size+1)+'–'+Math.min(total,page*size)+'</div><div class="pager-btns">'
    +'<button type="button" data-audit-page="'+(page-1)+'" '+(page<=1?'disabled':'')+' aria-label="Previous page">‹</button>'
    +Array.from({length:pages},(_,i)=>i+1).filter(i=>i===1||i===pages||Math.abs(i-page)<=1).map((i,idx,arr)=>((idx>0&&i-arr[idx-1]>1)?'<span>…</span>':'')+'<button type="button" class="'+(i===page?'on':'')+'" data-audit-page="'+i+'">'+i+'</button>').join('')
    +'<button type="button" data-audit-page="'+(page+1)+'" '+(page>=pages?'disabled':'')+' aria-label="Next page">›</button></div></div>';
  }
  $('#page').innerHTML='<div class="page-head"><span class="eyebrow">Full record of what happened</span><h1>Audit log</h1><p>Every sign-in, policy change, device removal, alert decision and mailbox action. Newest first. This record stays in your own database.</p></div>'
  +'<div class="panel"><div class="panel-head"><div><h2>Activity</h2><p class="sub">'+total+' recorded action'+(total===1?'':'s')+' · 10 per page</p></div><button class="btn ghost small" type="button" id="auditRefresh">Refresh</button></div>'+body+'</div>';
}
function renderTab(){
  const tab=S.tab;
  if(tab==='overview')renderOverview();
  else if(tab==='devices')renderDevices();
  else if(tab==='alerts')renderAlerts();
  else if(tab==='policy')renderPolicy();
  else if(tab==='setup')renderSetup();
  else if(tab==='integrations')renderIntegrations();
  else if(tab==='team')renderTeam();
  else if(tab==='audit')renderAudit();
  updateBadge();
}
function updateBadge(){
  const open=(S.data.alerts||[]).filter(a=>a.status==='open').length;
  $$('[data-alert-badge]').forEach(el=>{el.textContent=open;el.classList.toggle('hidden',!open);});
}
async function loadTab(){
  if(!S.token)return;
  const tab=S.tab;
  $('#page').innerHTML='<div class="panel"><div class="empty">Loading…</div></div>';
  try{
    if(tab==='overview'){
      const [sum,dev,al,conn,scans]=await Promise.all([
        api('/api/v1/summary'),api('/api/v1/devices'),api('/api/v1/alerts'),api('/api/v1/mail/connections'),api('/api/v1/mail/scans')
      ]);
      S.data.summary=sum.summary||{};S.data.devices=dev.devices||[];S.data.alerts=al.alerts||[];
      S.data.connections=conn.connections||[];S.data.scans=scans.scans||[];
    }else if(tab==='devices'){
      S.data.devices=(await api('/api/v1/devices')).devices||[];
    }else if(tab==='alerts'){
      S.data.alerts=(await api('/api/v1/alerts')).alerts||[];
    }else if(tab==='policy'){
      S.data.policy=(await api('/api/v1/policy')).policy;
    }else if(tab==='setup'){
      const [conn,scans]=await Promise.all([api('/api/v1/mail/connections'),api('/api/v1/mail/scans')]);
      S.data.connections=conn.connections||[];S.data.scans=scans.scans||[];
    }else if(tab==='integrations'){
      S.data.integrations=(await api('/api/v1/integrations')).integrations||[];
    }else if(tab==='team'){
      S.data.users=(await api('/api/v1/users')).users||[];
    }else if(tab==='audit'){
      const size=10, page=S.pages.audit||1, offset=(page-1)*size;
      const res=await api('/api/v1/audit?limit='+size+'&offset='+offset);
      S.data.auditRes=res;
    }
    if(S.tab===tab)renderTab();
  }catch(e){
    if(S.token&&S.tab===tab){
      $('#page').innerHTML='<div class="panel"><div class="empty"><strong>This page did not load</strong>'+esc(e.message)+'<br><button class="btn primary small" type="button" data-action="retry-tab">Try again</button></div></div>';
    }
  }
}
async function reloadOverviewData(){
  const [meRes,orgRes]=await Promise.all([api('/api/v1/auth/me'),api('/api/v1/org')]);
  S.me=meRes.user;S.org=orgRes.org;
  $('#orgName').textContent=orgRes.org.name||'Workspace';
  $('#orgMeta').textContent=(orgRes.org.id||'')+(orgRes.summary?(' · '+orgRes.summary.devices+' device'+(orgRes.summary.devices===1?'':'s')+' · '+orgRes.summary.open_alerts+' open alert'+(orgRes.summary.open_alerts===1?'':'s')):'');
  applyRole();
}
async function deleteDevice(id,name){
  try{
    await api('/api/v1/devices/'+encodeURIComponent(id),{method:'DELETE'});
    S.data.devices=(await api('/api/v1/devices')).devices||[];
    await reloadOverviewData();
    if(S.tab!=='devices')setTab('devices');else renderDevices();
    successModal('Device removed',name+' was removed. Its token no longer works.');
  }catch(e){errorModal('Device not removed',e.message);}
}
async function deleteAlert(id,title){
  try{
    await api('/api/v1/alerts/'+encodeURIComponent(id),{method:'DELETE'});
    S.data.alerts=(await api('/api/v1/alerts')).alerts||[];
    await reloadOverviewData();renderAlerts();
    successModal('Alert deleted','The alert was removed and the delete was written to the audit log.');
  }catch(e){errorModal('Alert not deleted',e.message);}
}
async function resolveAlert(id){
  try{
    await api('/api/v1/alerts/'+encodeURIComponent(id)+'/resolve',{method:'POST',body:JSON.stringify({})});
    S.data.alerts=(await api('/api/v1/alerts')).alerts||[];
    await reloadOverviewData();renderAlerts();
    successModal('Alert resolved','It moved to the Resolved list. You can still find it there.');
  }catch(e){errorModal('Alert not resolved',e.message);}
}
async function showDeviceReports(id){
  openModal({title:'Device reports',body:'Loading reports…',okText:'Close',icon:'info'});
  $('#modalOk').disabled=true;$('#modalCancel').classList.add('hidden');
  try{
    const res=await api('/api/v1/devices/'+encodeURIComponent(id)+'/reports');
    const list=res.reports||[];
    $('#modalTitle').textContent=list.length?('Reports ('+list.length+')'):'No reports yet';
    $('#modalBody').textContent=list.length?list.slice(0,8).map(r=>fmtDate(r.created_at)+' · risk '+r.risk_score+' · '+(r.findings?.length||0)+' finding'+((r.findings?.length||0)===1?'':'s')).join('\n'):'This device has not sent a report yet. Reports arrive after the agent checks in.';
    $('#modalOk').disabled=false;
  }catch(e){$('#modalOk').disabled=false;closeModal(true);errorModal('Reports not loaded',e.message);}
}
async function deleteMail(id,name){
  try{
    await api('/api/v1/mail/connections/'+encodeURIComponent(id),{method:'DELETE'});
    const [c,sc]=await Promise.all([api('/api/v1/mail/connections'),api('/api/v1/mail/scans')]);
    S.data.connections=c.connections||[];S.data.scans=sc.scans||[];renderSetup();
    successModal('Mailbox removed',name+' was disconnected. Hold will no longer check it.');
  }catch(e){errorModal('Mailbox not removed',e.message);}
}
async function deleteIntegration(id,name){
  try{
    await api('/api/v1/integrations/'+encodeURIComponent(id),{method:'DELETE'});
    S.data.integrations=(await api('/api/v1/integrations')).integrations||[];
    if(S.newIntegrationToken&&S.newIntegrationToken.id===id)S.newIntegrationToken=null;
    renderIntegrations();
    successModal('Integration deleted',name+' was disabled. Its token no longer works.');
  }catch(e){errorModal('Integration not deleted',e.message);}
}
async function deleteUser(id,name){
  try{
    await api('/api/v1/users/'+encodeURIComponent(id),{method:'DELETE'});
    S.data.users=(await api('/api/v1/users')).users||[];renderTeam();
    successModal('Member removed',name+' can no longer sign in. Their past actions stay in the audit log.');
  }catch(e){errorModal('Member not removed',e.message);}
}
function openAlertDetail(id){
  const a=(S.data.alerts||[]).find(x=>x.id===id);if(!a)return;
  openModal({title:a.title,body:'Severity: '+a.severity+'\nStatus: '+a.status+'\nCreated: '+fmtDate(a.created_at)+'\n\n'+(a.body||'No further detail.')+'\n\nAlert ID: '+a.id,okText:'Close',icon:'info'});
}
function openAuditDetail(id){
  const a=(S.data.auditRes?.audit||[]).find(x=>x.id===id);if(!a)return;
  openModal({title:auditLabel(a.action),body:'When: '+fmtDate(a.created_at)+'\nActor: '+(a.actor_type||'')+' / '+(a.actor_id||'')+'\nTarget: '+(a.target||'—')+(a.ip?'\nIP: '+a.ip:'')+'\n\n'+JSON.stringify(a.detail||{},null,2),okText:'Close',icon:'info'});
}
document.addEventListener('click',e=>{
  const mClose=e.target.closest('[data-modal-close]');
  if(mClose){closeModal(true);return;}
  if(e.target.closest('#modalOk')){const cb=openModal.onOk;closeModal(true);if(cb)cb();return;}
  if(e.target.closest('#modalCancel')){closeModal(false);return;}
  const menu=e.target.closest('#menuBtn');if(menu){if($('#mobileMenu').classList.contains('hidden'))openMenu();else closeMenu();return;}
  if(e.target.closest('#menuBackdrop')){closeMenu();return;}
  const tabBtn=e.target.closest('[data-tab]');if(tabBtn){setTab(tabBtn.getAttribute('data-tab'));return;}
  const goto=e.target.closest('[data-goto]');if(goto){setTab(goto.getAttribute('data-goto'));return;}
  const pageBtn=e.target.closest('[data-page]');if(pageBtn){const [k,n]=pageBtn.getAttribute('data-page').split(':');setPage(k,n);return;}
  const auditBtn=e.target.closest('[data-audit-page]');if(auditBtn){const n=Number(auditBtn.getAttribute('data-audit-page'));if(n>=1){S.pages.audit=n;loadTab();}return;}
  const af=e.target.closest('[data-alert-filter]');if(af){S.filters.alerts=af.getAttribute('data-alert-filter');S.pages.alerts=1;renderAlerts();return;}
  if(e.target.closest('#auditRefresh')){loadTab();return;}
  if(e.target.closest('#policyReset')){renderPolicy();return;}
  const act=e.target.closest('[data-action]');if(!act)return;
  const a=act.getAttribute('data-action'), id=act.getAttribute('data-id'), name=act.getAttribute('data-name')||'';
  if(a==='retry-tab')loadTab();
  else if(a==='device-reports')showDeviceReports(id);
  else if(a==='delete-device')confirmModal('Remove device?','Remove '+name+' from this workspace?\n\nIts token stops working at once. Past reports and alerts stay in the record.', 'Remove device',()=>deleteDevice(id,name));
  else if(a==='resolve-alert')resolveAlert(id);
  else if(a==='delete-alert')confirmModal('Delete alert?','Delete this alert?\n\n'+(act.getAttribute('data-title')||'')+'\n\nThe delete is written to the audit log.','Delete alert',()=>deleteAlert(id));
  else if(a==='alert-detail')openAlertDetail(id);
  else if(a==='audit-detail')openAuditDetail(id);
  else if(a==='scan-mail')scanMail(id,name);
  else if(a==='delete-mail')confirmModal('Remove mailbox?','Disconnect '+name+'?\n\nHold stops checking this mailbox. Scan history stays.','Remove mailbox',()=>deleteMail(id,name));
  else if(a==='delete-integration')confirmModal('Delete integration?','Delete '+name+'?\n\nIts token stops working at once. Past alerts stay.','Delete integration',()=>deleteIntegration(id,name));
  else if(a==='scan-integration')scanIntegration(id,name);
  else if(a==='delete-user')confirmModal('Remove team member?','Remove '+name+' from this workspace?\n\nThey can no longer sign in. Their past actions stay in the audit log.','Remove member',()=>deleteUser(id,name));
  else if(a==='copy-enroll')copyText(S.enrollToken?.token||'','Token copied','The enrollment token is on your clipboard.');
  else if(a==='copy-integration-token')copyText(S.newIntegrationToken?.token||'','Token copied','The integration token is on your clipboard.');
  else if(a==='copy-integration-curl'){const base=location.origin,id=S.newIntegrationToken?.id||'INTEGRATION_ID',tok=S.newIntegrationToken?.token||'hx_int_...';copyText('curl -X POST '+base+'/api/v1/integrations/'+id+'/ingest -H "Authorization: Bearer '+tok+'" -H "Content-Type: application/json" -d \'{"title":"Test event","severity":"low","body":"Test from curl"}\'','Example copied','Paste it into a terminal to send a test event.');}
});
document.addEventListener('change',e=>{
  if(e.target.id==='mailProvider')toggleMailFields();
  if(e.target.id==='intKind')toggleIntegrationFields();
});
document.addEventListener('input',e=>{
  if(e.target.id==='deviceSearch'){S.filters.devices=e.target.value;S.pages.devices=1;const pos=e.target.selectionStart;renderDevices();const el=$('#deviceSearch');if(el){el.focus();try{el.setSelectionRange(pos,pos);}catch(_){}}}
  if(e.target.id==='alertSearch'){S.filters.alertQuery=e.target.value;S.pages.alerts=1;const pos=e.target.selectionStart;renderAlerts();const el=$('#alertSearch');if(el){el.focus();try{el.setSelectionRange(pos,pos);}catch(_){}}}
});
document.addEventListener('submit',e=>{
  if(e.target.id==='policyForm')savePolicy(e);
  if(e.target.id==='enrollForm')submitEnroll(e);
  if(e.target.id==='mailForm')submitMail(e);
  if(e.target.id==='integrationForm')submitIntegration(e);
  if(e.target.id==='userForm')submitUser(e);
});
document.addEventListener('keydown',e=>{
  const root=$('#modalRoot');
  if(!root.classList.contains('hidden')){
    if(e.key==='Escape'){e.preventDefault();closeModal(false);return;}
    if(e.key==='Tab'){
      const f=Array.from(root.querySelectorAll('button:not(.hidden):not(:disabled),input,select,textarea')).filter(el=>el.offsetParent!==null);
      if(!f.length)return;const first=f[0],last=f[f.length-1];
      if(e.shiftKey&&document.activeElement===first){e.preventDefault();last.focus();}
      else if(!e.shiftKey&&document.activeElement===last){e.preventDefault();first.focus();}
    }
  }
  if(e.key==='Escape')closeMenu();
});
$('#loginForm').addEventListener('submit',async e=>{
  e.preventDefault();
  const btn=$('#loginBtn'),msg=$('#loginMsg');
  msg.classList.remove('show');btn.disabled=true;btn.textContent='Signing in…';
  try{
    const res=await api('/api/v1/auth/login',{method:'POST',body:JSON.stringify({email:$('#email').value.trim(),password:$('#password').value})});
    S.token=res.token;localStorage.setItem('hold_platform_token',res.token);S.me=res.user;
    $('#password').value='';await loadAll();
  }catch(err){msg.textContent=err.message;msg.classList.add('show');}
  btn.disabled=false;btn.textContent='Sign in';
});
$('#refreshBtn').addEventListener('click',refreshCurrent);
$('#logoutBtn').addEventListener('click',()=>logout(true));
$('#logoutBtnMobile').addEventListener('click',()=>logout(true));
if(S.token)loadAll();else showLogin();
</script>
</body>
</html>'''


def attach_dashboard(app: FastAPI, service=None, settings=None) -> None:
    """Serve the dashboard at / and its local font files at /platform-assets/{name}."""
    font_dirs = [
        Path(__file__).resolve().parents[1] / "hold" / "static" / "fonts",
        Path(__file__).resolve().parents[2] / "hold" / "static" / "fonts",
    ]
    font_name = re.compile(r"^[A-Za-z0-9-]+\.woff2$")

    @app.get("/", response_class=HTMLResponse)
    @app.get("/dashboard", response_class=HTMLResponse)
    def dashboard():
        return HTMLResponse(DASHBOARD_HTML)

    @app.get("/platform-assets/{name}")
    def platform_asset(name: str):
        if not font_name.match(name):
            raise HTTPException(404, "Asset not found.")
        for base in font_dirs:
            candidate = base / name
            if candidate.is_file():
                return FileResponse(candidate, media_type="font/woff2",
                                    headers={"Cache-Control": "public, max-age=86400"})
        raise HTTPException(404, "Asset not found.")

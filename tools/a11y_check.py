#!/usr/bin/env python3
"""Basic static HTML accessibility checks for static/index.html."""
import pathlib, re, sys
p=pathlib.Path(__file__).resolve().parents[1]/'static/index.html'
s=p.read_text(encoding='utf-8')
checks=[]
def check(name, ok, detail=''):
    checks.append((name,bool(ok),detail))
check('html lang', re.search(r'<html[^>]+lang=',s))
check('html dir rtl', re.search(r'<html[^>]+dir=["\']rtl["\']',s))
check('title', re.search(r'<title>[^<]+</title>',s))
check('viewport', 'name="viewport"' in s or "name='viewport'" in s)
imgs=re.findall(r'<img\b[^>]*>',s,re.I)
check('images have alt', all(re.search(r'\balt=',x,re.I) for x in imgs), f'{len(imgs)} images')
buttons=re.findall(r'<button\b[^>]*>(.*?)</button>',s,re.I|re.S)
check('buttons have text or aria-label', all(re.sub(r'<[^>]+>','',b).strip() for b in buttons), f'{len(buttons)} static buttons')
inputs=re.findall(r'<input\b[^>]*>',s,re.I)
check('inputs labelled/placeholder/aria', all(('aria-label' in x or 'placeholder' in x or 'id=' in x) for x in inputs), f'{len(inputs)} inputs')
check('focus style present', ':focus' in s)
check('skip/landmark or main', '<main' in s or 'role="main"' in s)
failed=[c for c in checks if not c[1]]
for name,ok,detail in checks: print(('PASS' if ok else 'FAIL'),name,detail)
print(f'A11Y BASIC: {len(checks)-len(failed)}/{len(checks)}')
sys.exit(1 if failed else 0)

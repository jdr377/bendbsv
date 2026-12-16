import re

src = open(r'pkgs/protocols/hd.bend', encoding='utf-8').read()
words = []
for i in range(32):
    m = re.search(r'def wordlist_c%02d\(\)[^\n]*:\n(.*?)(?=\ndef |\Z)' % i, src, re.S)
    assert m, i
    chunk = re.findall(r'"([a-z]+)"', m.group(1))
    assert len(chunk) == 64, (i, len(chunk))
    words += chunk
print(len(words), len(set(words)))
print(words[:5], words[-5:])
print('legal', words.index('legal'), 'winner', words.index('winner'),
      'yellow', words.index('yellow'), 'zoo', words.index('zoo'), 'about', words.index('about'))
open(r'conformance/core-wave-9/recovery/bip39_english.txt', 'w', newline='\n').write('\n'.join(words) + '\n')

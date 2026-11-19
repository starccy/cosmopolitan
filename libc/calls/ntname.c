#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/str/str.h"

// ntfs names can't hold : * ? " < > | and win32 drops a trailing dot or
// space. they're stored the way wsl and cygwin store them, in the
// private use area at 0xf000 plus the character, and read back as what
// they stand for.

// maps the names of a backslashed path from unit `i` on
textwindows void __ntname_map(char16_t *p, int n, int i) {
  for (; i < n; ++i) {
    switch (p[i]) {
      case ':':
      case '*':
      case '?':
      case '"':
      case '<':
      case '>':
      case '|':
        p[i] |= 0xf000;
        break;
      case '.':
        // "." and ".." stay what they are
        if (!i || p[i - 1] == '\\' ||
            (p[i - 1] == '.' && (i == 1 || p[i - 2] == '\\')))
          break;
        // fallthrough
      case ' ':
        if (i + 1 == n || p[i + 1] == '\\')
          p[i] |= 0xf000;
        break;
      default:
        break;
    }
  }
}

// turns them back in a utf-8 string of `n` bytes, returning its new length
textwindows int __ntname_unmap(char *p, int n) {
  int i, j;
  for (i = j = 0; i < n; ++i) {
    int a = p[i] & 255;
    if (a == 0xef && i + 2 < n) {
      int b = p[i + 1] & 255, c = p[i + 2] & 255;
      if ((b == 0x80 && (c == 0xa0 || c == 0xa2 || c == 0xaa || c == 0xae ||
                         c == 0xba || c == 0xbc || c == 0xbe || c == 0xbf)) ||
          (b == 0x81 && c == 0xbc)) {
        p[j++] = (b == 0x80 ? 0 : 0x40) | (c & 0x3f);
        i += 2;
        continue;
      }
    }
    p[j++] = a;
  }
  p[j] = 0;
  return j;
}


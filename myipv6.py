
import re

_HEX_RE = re.compile(r'^[0-9a-fA-F]+$')


def _is_hex(token):
    return isinstance(token, str) and token != '' and bool(_HEX_RE.match(token))


def compressed(hextets):
    best_doublecolon_start = -1
    best_doublecolon_len = 0
    doublecolon_start = -1
    doublecolon_len = 0
    for index, hextet in enumerate(hextets):
        if hextet == '0':
            doublecolon_len += 1
            if doublecolon_start == -1:
                # Start of a sequence of zeros.
                doublecolon_start = index
            if doublecolon_len > best_doublecolon_len:
                # This is the longest sequence of zeros so far.
                best_doublecolon_len = doublecolon_len
                best_doublecolon_start = doublecolon_start
        else:
            doublecolon_len = 0
            doublecolon_start = -1

    if best_doublecolon_len > 1:
        best_doublecolon_end = (best_doublecolon_start +
                                best_doublecolon_len)
        # For zeros at the end of the address.
        if best_doublecolon_end == len(hextets):
            hextets += ['']
        hextets[best_doublecolon_start:best_doublecolon_end] = ['']
        # For zeros at the beginning of the address.
        if best_doublecolon_start == 0:
            hextets = [''] + hextets
    return hextets

def hexstr2ipv6(hex_str):
    '''
    Parameters:
        - hex_str: str. full IPv6 str withOUT ':' among nybbles, e.g. 20010db8000000000000000000000000
    Returns:
        compressed IPv6 addresses: str.  e.g.  2001:db8::   (非法输入返回 None)
    '''
    if not isinstance(hex_str, str) or len(hex_str) != 32 or not _is_hex(hex_str):
        return None
    hextets = ['%x' % int(hex_str[x:x+4], 16) for x in range(0, 32, 4)]
    a = compressed(hextets)
    return ':'.join(a)


def ipv62hexstr(ip):
    '''
2001:db8:: to 20010db8000000000000000000000000
    对非法地址(含 None/float/残缺串)返回 None, 由调用方过滤, 避免把异常值传到下游。
'''
    return ipv6explod(ip)


def ipseg2str(ipseglist:list):
    strlist = []
    for ipseg in ipseglist:
        # 防护: 段长度>4 时不做负数重复(原 (4-len)*'0' 会得到空串导致结果偏短)
        pad = (4 - len(ipseg)) * '0' if len(ipseg) <= 4 else ''
        hexstr = pad + ipseg
        strlist.append(hexstr)
    return ''.join(strlist)


def compressedipv6exploded(parts_list:list):
    '''
    explode ipv6 str with '::' in it. parts_list = ipv6.split('::')
    段数超过 8(非法地址)时返回 None。
    '''
    part1, part2 = parts_list
    part1_list = part1.split(':') if part1 else []
    part2_list = part2.split(':') if part2 else []
    middle_count = 8 - len(part1_list) - len(part2_list)
    if middle_count < 0:
        return None
    middle0str = '0000' * middle_count
    ipv6_exploded = ipseg2str(part1_list) + middle0str + ipseg2str(part2_list)
    return ipv6_exploded

def ipv6explod(ipv6):
    # 源头防护: 非字符串/空串/None/float 一律返回 None
    if not isinstance(ipv6, str):
        return None
    s = ipv6.strip()
    if s == '':
        return None
    try:
        if '::' in s:
            ipv6exploded = compressedipv6exploded(s.split('::'))
        else:
            ipv6exploded = ipseg2str(s.split(':'))
    except Exception:
        return None
    # 校验: 必须是 32 位十六进制串, 否则判为非法地址
    if not isinstance(ipv6exploded, str) or len(ipv6exploded) != 32 or not _is_hex(ipv6exploded):
        return None
    return ipv6exploded

def ipv62dec(ipv6:str):
    '''
    convert IPv6 address to decimal format; 非法地址返回 None
    '''
    ipv6exploded = ipv6explod(ipv6)
    if ipv6exploded is None:
        return None
    return int(ipv6exploded, 16)

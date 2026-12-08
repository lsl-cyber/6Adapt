from myio import (
    write_densityList2file,
    write_list2file,
    read_densityList,
    read_big_file
)

from mytime import get_time_now, get_currentime

from space_partition import (
    space_partition,
    mvc as _mvc_original,
    output_seed_regions,
    leftmost
)

# ============================================================
# Safe wrapper for mvc: handle empty min_keys gracefully
# This prevents ValueError: min() arg is an empty sequence
# when processing certain datasets (e.g., seed_S3.txt)
# ============================================================

def mvc(node):
    """
    Safe wrapper around space_partition.mvc that catches the
    'min() arg is an empty sequence' error.
    
    When min_keys is empty (can happen with certain address
    distributions), we return an empty dict so that the
    space_partition algorithm simply skips this node branch
    instead of crashing.
    """
    try:
        return _mvc_original(node)
    except ValueError as e:
        # 兼容新旧两种措辞：
        #   旧: 'min() arg is an empty sequence'
        #   新: 'min() iterable argument is empty'
        _msg = str(e)
        if 'min()' in _msg and 'empty' in _msg:
            import logging
            print(
                "[WARN] mvc encountered empty min_keys, "
                "skipping this node. Error: %s" % e
            )
            return {}
        raise  # Re-raise if it's a different ValueError

import time
import multiprocessing
import subprocess
import ipaddress

from pattern import (
    process_find_subpattern6,
    pattern2ipv6s_simple,
    pattern2ipv6s_conservative,
    pattern2ipv6s_count,
    get_pattern_simple
)


import os
import json
from myipv6 import ipv62hexstr

K = 10**3
M = 10**6

# ============================================================
# ZMap Configuration
# ============================================================
ZMAP_SOURCE_IP = "xxxx:xxxx::1"
ZMAP_RATE = 10000
ZMAP_MODULE = "icmp6_echoscan"
ZMAP_OUTPUT_FILE = "active_icmp.txt"
ZMAP_TEMP_TARGET_FILE = "zmap_targets_tmp.txt"

# ============================================================
# 辅助函数: IPv6标准化
# ============================================================

def norm_ipv6(addr):
    """标准化IPv6地址为压缩格式，去除前导零"""
    if not addr:
        return None
    addr = str(addr).strip()
    if not addr:
        return None
    # 去掉可能带的端口/前缀长度
    if '/' in addr:
        addr = addr.split('/')[0]
    if addr.startswith('['):
        addr = addr.strip('[]')
    try:
        import ipaddress as ipmod
        return str(ipmod.IPv6Address(addr))
    except Exception:
        return None


def load_ip_file(path):
    """读取地址文件并标准化去重"""
    result = []
    seen = set()
    if not os.path.exists(path):
        print("[WARN] File not found: %s" % path)
        return result
    with open(path, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            ip = norm_ipv6(line)
            if ip and ip not in seen:
                seen.add(ip)
                result.append(ip)
    return result


def write_ip_file(path, ips):
    """写入地址列表到文件"""
    os.makedirs(os.path.dirname(path) if os.path.dirname(path) else '.', exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        for ip in ips:
            f.write(str(ip) + "\n")


def save_iterative_state(state_path, used_patterns, probed_set, pattern_cursor, processed_seed_set):
    """持久化迭代状态到JSON文件"""
    state = {
        'used_patterns': list(used_patterns),
        'probed_set': list(probed_set),
        'pattern_cursor': pattern_cursor,
        'processed_seed_set': list(processed_seed_set),
    }
    with open(state_path, 'w', encoding='utf-8') as f:
        json.dump(state, f)
    print("[State] Saved iterative state to %s" % state_path)


def load_iterative_state(state_path):
    """从JSON文件加载迭代状态"""
    if os.path.exists(state_path):
        try:
            with open(state_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            print("[State] Loaded iterative state from %s" % state_path)
            return {
                'used_patterns': set(data.get('used_patterns', [])),
                'probed_set': set(data.get('probed_set', [])),
                'pattern_cursor': data.get('pattern_cursor', {}),
                'processed_seed_set': set(data.get('processed_seed_set', [])),
            }
        except Exception as e:
            print("[State] Failed to load state: %s, using empty state" % e)
    return {
        'used_patterns': set(),
        'probed_set': set(),
        'pattern_cursor': {},
        'processed_seed_set': set(),
    }




# ============================================================
# 1. subpattern density
# ============================================================

def format_subpatternJsonList(
        jsonlist: list,
        seed_regions: list,
        num_freed):

    '''
    return pattern_density_list,
    no duplicate pattern.
    Sort by Density DESC.
    '''

    density_list = []

    # original seed-region patterns
    for seed_region in seed_regions:

        pattern = seed_region[0]

        freed = pattern.count('*')

        if freed > num_freed:
            continue

        seeds = seed_region[2]

        density = seed_region[1]

        density_list.append(
            (pattern, density, seeds)
        )

    # subpatterns
    for subpattern_list in jsonlist:

        for item in subpattern_list:

            pattern = item['pattern']
            subpatterns = item['subpatterns']

            for sub in subpatterns:

                subpattern = sub['subpattern']

                density = float(sub['density'])

                seeds = sub['seeds']

                freed = subpattern.count('*')

                if freed > num_freed:
                    continue

                density_list.append(
                    (subpattern, density, seeds)
                )

    # sort according to density
    density_list = sorted(
        density_list,
        key=lambda x: x[1],
        reverse=True
    )

    # remove duplicated patterns
    density_list_noduplicate = []

    patterns = set()

    for pattern, density, seeds in density_list:

        if pattern in patterns:
            continue

        density_list_noduplicate.append(
            (pattern, density, seeds)
        )

        patterns.add(pattern)

    return density_list_noduplicate


# ============================================================
# 2. Adaptive Beta: Density + Coverage
# ============================================================

def calculate_partition_metrics(seed_regions, total_seed_count):
    """
    Calculate the two structural indicators used by Adaptive Beta V3.

    For each valid region R (|R| >= 2):

        F(R) = number of '*' in the region pattern
        D_R  = |R| / 16^F(R)

    The density used here follows the seed-weighted definition used in
    V2 so that larger valid regions contribute according to their seed
    count:

        D_w(beta) = sum(|R| * D_R) / sum(|R|)

    In addition, V3 introduces seed coverage:

        C(beta) = valid_seed_num / total_seed_count

    where valid_seed_num is the number of seeds belonging to regions
    containing at least two seeds.  This prevents density alone from
    driving the solution toward excessively fine partitions.

    Return:
        weighted_density
        coverage
        valid_region_num
        valid_seed_num
    """

    total_valid_seed_num = 0
    weighted_density_sum = 0.0
    valid_region_num = 0

    for seeds in seed_regions:

        # A singleton region cannot form a meaningful pattern.
        if len(seeds) < 2:
            continue

        pattern = get_pattern_simple(seeds)
        free_dimension = pattern.count('*')

        address_space = 16 ** free_dimension

        region_density = (
            float(len(seeds)) / float(address_space)
        )

        total_valid_seed_num += len(seeds)

        weighted_density_sum += (
            len(seeds) * region_density
        )

        valid_region_num += 1

    if total_valid_seed_num == 0:
        return 0.0, 0.0, 0, 0

    weighted_density = (
        weighted_density_sum
        / float(total_valid_seed_num)
    )

    if total_seed_count > 0:
        coverage = (
            float(total_valid_seed_num)
            / float(total_seed_count)
        )
    else:
        coverage = 0.0

    return (
        weighted_density,
        coverage,
        valid_region_num,
        total_valid_seed_num
    )


def _min_max_normalize(values):
    """Normalize a list to [0, 1] using min-max normalization."""

    if not values:
        return []

    vmin = min(values)
    vmax = max(values)

    if vmax - vmin <= 1e-15:
        # If all candidates have the same value, every candidate gets
        # the same normalized value instead of causing division by zero.
        return [1.0 for _ in values]

    return [
        (v - vmin) / float(vmax - vmin)
        for v in values
    ]


# ============================================================
# 3. Adaptive Beta Selection
# ============================================================

def select_adaptive_beta_v3(
        hitlist_exploded,
        indicator_func=mvc,
        beta_candidates=None,
        result_dir=None,
        density_weight=0.5):

    """
    Adaptive Beta Selection V3.

    Motivation:
        V1/V2 use Pattern Density as the main selection criterion.
        In the observed experiments, Density monotonically favors small
        beta values, causing all datasets to select beta=16.

    V3 therefore evaluates two complementary structural indicators:

        1. Pattern Density D_w(beta):
           measures how compact the seed regions are.

        2. Seed Coverage C(beta):
           measures how many seeds belong to non-singleton regions.

    Both indicators are min-max normalized across candidate beta values:

        D_hat(beta) = normalize(D_w(beta))
        C_hat(beta) = normalize(C(beta))

    The final score is:

        Score(beta) = alpha * D_hat(beta)
                    + (1-alpha) * C_hat(beta)

    where alpha = density_weight.

    Default:
        alpha = 0.5

    Thus the selected beta balances:
        - high internal region density, and
        - high seed coverage.

    The final beta is the candidate with maximum Score.  If scores are
    equal within floating-point precision, the larger beta is selected.

    IMPORTANT:
        This selection stage does NOT use final Hit Rate and does NOT
        perform subpattern mining.  It only uses the seed set and the
        MVC partition structure, so the downstream evaluation remains
        separate from beta selection.
    """

    if beta_candidates is None:
        beta_candidates = [
            16,
            32,
            64,
            128,
            256,
            512,
            1024
        ]

    beta_candidates = sorted(
        set(int(x) for x in beta_candidates)
    )

    if not beta_candidates:
        raise ValueError('beta_candidates cannot be empty')

    if not (0.0 <= density_weight <= 1.0):
        raise ValueError(
            'density_weight must be in [0, 1]'
        )

    total_seed_count = len(hitlist_exploded)

    print('\n')
    print('=' * 92)
    print('Adaptive Beta Selection V3: Density + Coverage')
    print('=' * 92)
    print(
        'Density weight alpha = %.2f, Coverage weight = %.2f'
        % (density_weight, 1.0 - density_weight)
    )

    beta_records = []

    # --------------------------------------------------------
    # Step 1: evaluate every candidate beta
    # --------------------------------------------------------

    for beta in beta_candidates:

        print(
            '\n[%s] evaluate beta=%s'
            % (get_currentime(), beta)
        )

        start_time = time.time()

        try:
            seed_regions = space_partition(
                exploded_hitlist=hitlist_exploded,
                th=beta,
                func=indicator_func
            )
        except ValueError as e:
            print(
                "[ERROR] space_partition failed for beta=%s: %s"
                % (beta, e)
            )
            import traceback
            traceback.print_exc()
            # On partition failure, use a fallback: treat all seeds as one region
            seed_regions = [(hitlist_exploded, 0.0, hitlist_exploded)]
            print(
                "[WARN] Using fallback partition for beta=%s "
                "(%d seeds in 1 region)" % (beta, len(hitlist_exploded))
            )

        partition_time = time.time() - start_time

        (
            density,
            coverage,
            valid_region_num,
            valid_seed_num
        ) = calculate_partition_metrics(
            seed_regions,
            total_seed_count
        )

        record = {
            'beta': beta,
            'density': density,
            'coverage': coverage,
            'valid_region_num': valid_region_num,
            'valid_seed_num': valid_seed_num,
            'total_seed_num': total_seed_count,
            'region_num': len(seed_regions),
            'partition_time': partition_time,
            'density_norm': None,
            'coverage_norm': None,
            'score': None,
            'selected': False
        }

        beta_records.append(record)

        print(
            '[Adaptive Beta V3] beta=%s, density=%.10f, '
            'coverage=%.6f, regions=%s, valid_seeds=%s, time=%.4fs'
            % (
                beta,
                density,
                coverage,
                len(seed_regions),
                valid_seed_num,
                partition_time
            )
        )

    # --------------------------------------------------------
    # Step 2: normalize Density and Coverage separately
    # --------------------------------------------------------

    density_values = [
        r['density'] for r in beta_records
    ]

    coverage_values = [
        r['coverage'] for r in beta_records
    ]

    density_norm_values = _min_max_normalize(
        density_values
    )

    coverage_norm_values = _min_max_normalize(
        coverage_values
    )

    # --------------------------------------------------------
    # Step 3: calculate combined score
    # --------------------------------------------------------

    for i, record in enumerate(beta_records):

        record['density_norm'] = density_norm_values[i]
        record['coverage_norm'] = coverage_norm_values[i]

        record['score'] = (
            density_weight * record['density_norm']
            + (1.0 - density_weight)
            * record['coverage_norm']
        )

    # --------------------------------------------------------
    # Step 4: select maximum score
    # --------------------------------------------------------

    selected_record = max(
        beta_records,
        key=lambda r: (r['score'], r['beta'])
    )

    selected_record['selected'] = True

    best_beta = selected_record['beta']
    best_density = selected_record['density']
    best_coverage = selected_record['coverage']
    best_score = selected_record['score']

    # Re-run the selected partition once for the downstream pipeline.
    # This does not perform subpattern mining.
    try:
        best_seed_regions = space_partition(
            exploded_hitlist=hitlist_exploded,
            th=best_beta,
            func=indicator_func
        )
    except ValueError as e:
        print(
            "[ERROR] space_partition failed for best_beta=%s: %s"
            % (best_beta, e)
        )
        import traceback
        traceback.print_exc()
        best_seed_regions = [(hitlist_exploded, 0.0, hitlist_exploded)]
        print(
            "[WARN] Using fallback partition for best_beta=%s" % best_beta
        )

    # --------------------------------------------------------
    # Print final result
    # --------------------------------------------------------

    print('\n')
    print('-' * 92)
    print('Adaptive Beta V3 Result')
    print('-' * 92)

    print(
        '%-8s %-16s %-12s %-14s %-14s %-12s %-10s'
        % (
            'beta',
            'density',
            'coverage',
            'density_norm',
            'coverage_norm',
            'score',
            'selected'
        )
    )

    for record in beta_records:

        print(
            '%-8d %-16.10f %-12.6f %-14.6f %-14.6f %-12.6f %-10s'
            % (
                record['beta'],
                record['density'],
                record['coverage'],
                record['density_norm'],
                record['coverage_norm'],
                record['score'],
                'YES' if record['selected'] else 'NO'
            )
        )

    print('-' * 92)

    print(
        '[Adaptive Beta V3] selected beta = %s'
        % best_beta
    )

    print(
        '[Adaptive Beta V3] selected density = %.10f'
        % best_density
    )

    print(
        '[Adaptive Beta V3] selected coverage = %.6f'
        % best_coverage
    )

    print(
        '[Adaptive Beta V3] selected score = %.6f'
        % best_score
    )

    print('-' * 92)

    # --------------------------------------------------------
    # Save detailed evaluation results
    # --------------------------------------------------------

    if result_dir is not None:

        filename = os.path.join(
            result_dir,
            'adaptive_beta_v3_result.txt'
        )

        with open(filename, 'w') as fw:

            fw.write(
                'beta\tdensity\tcoverage\tdensity_norm\t'
                'coverage_norm\tscore\tregion_num\t'
                'valid_region_num\tvalid_seed_num\t'
                'total_seed_num\tpartition_time\tselected\n'
            )

            for record in beta_records:

                fw.write(
                    '%d\t%.10f\t%.6f\t%.6f\t%.6f\t'
                    '%.6f\t%d\t%d\t%d\t%d\t%.6f\t%s\n'
                    % (
                        record['beta'],
                        record['density'],
                        record['coverage'],
                        record['density_norm'],
                        record['coverage_norm'],
                        record['score'],
                        record['region_num'],
                        record['valid_region_num'],
                        record['valid_seed_num'],
                        record['total_seed_num'],
                        record['partition_time'],
                        '1' if record['selected'] else '0'
                    )
                )

            fw.write('\n')
            fw.write(
                'density_weight\t%.6f\n'
                % density_weight
            )
            fw.write(
                'coverage_weight\t%.6f\n'
                % (1.0 - density_weight)
            )
            fw.write(
                'selected_beta\t%d\n'
                % best_beta
            )
            fw.write(
                'selected_density\t%.10f\n'
                % best_density
            )
            fw.write(
                'selected_coverage\t%.6f\n'
                % best_coverage
            )
            fw.write(
                'selected_score\t%.6f\n'
                % best_score
            )

        print(
            '[Adaptive Beta V3] result saved to %s'
            % filename
        )

    return (
        best_beta,
        best_seed_regions,
        beta_records
    )


# ============================================================
# 4. Pattern Refining
# ============================================================

def process_generate_refine_targets_simple2(
        output_dir: str,
        pattern_density_list: list,
        filename_refinePattern_out: str,
        budget=10**7,
        input_seeds={},
        start_input='0'):

    '''
    store targets in one file
    '''

    targets_all = set()

    patterns_generated = set()

    budget_total = budget

    if start_input != '3':

        print(
            'pattern.refine.txt not find, '
            'refining patterns(conservative)'
        )

        pattern_conservative_list = \
            patterns_refine_conservative(
                pattern_density_list,
                '',
                filename_refinePattern_out
            )

    else:

        pattern_conservative_list = \
            read_refine_conservative_pattern(
                filename_refinePattern_out
            )

    for pattern, density, representation, seeds \
            in pattern_conservative_list:

        if pattern in patterns_generated:
            continue

        patterns_generated.add(pattern)

        targets_generated = \
            pattern2ipv6s_conservative(
                pattern,
                representation
            )

        targets_generated = \
            set(targets_generated) - set(input_seeds)

        targets_all.update(targets_generated)

        budget_total -= len(targets_generated)

        if budget_total <= 0:
            break

    output_filename = \
        output_dir + f'target{budget}'

    write_list2file(
        targets_all,
        output_filename
    )

    print(
        get_currentime(),
        'generate targets with conservative patterns done'
    )


# ============================================================
# 5. No Refinement Target Generation
# ============================================================

def process_generate_targets_simple2v2(
        output_dir: str,
        pattern_density_list: list,
        budget=10**6,
        input_seeds={}):

    '''
    Directly generate targets without pattern refinement.
    '''

    input_seeds = set(input_seeds)

    total_budget = budget

    patterns_generated = set()

    pattern_density_list_3dplus = []

    all_targets = set()

    # --------------------------------------------------------
    # Generate <= 3 free-dimension patterns
    # --------------------------------------------------------

    while total_budget > 0:

        for pattern, density, seeds \
                in pattern_density_list:

            if density == 1.0:
                continue

            pfreed = pattern.count('*')

            if pfreed > 3:

                pattern_density_list_3dplus.append(
                    (pattern, density, seeds)
                )

                continue

            if pattern in patterns_generated:
                continue

            patterns_generated.add(pattern)

            targets_generated = \
                pattern2ipv6s_simple(pattern)

            targets_generated = \
                set(targets_generated) - input_seeds

            len_origin = len(all_targets)

            all_targets.update(targets_generated)

            budget_cost = \
                len(all_targets) - len_origin

            total_budget -= budget_cost

            if total_budget <= 0:
                break

        print(
            '3d pattern done, budget left',
            total_budget
        )

        # ----------------------------------------------------
        # Safety check
        # ----------------------------------------------------

        if not patterns_generated:
            break

        break

    # --------------------------------------------------------
    # Generate > 3 free-dimension patterns
    # --------------------------------------------------------

    num_round = 0

    num2generate = \
        256 if total_budget > 1*K else 16

    pattern_density_list_3dplus.sort(
        key=lambda x: x[1],
        reverse=True
    )

    while (
        total_budget > 0
        and pattern_density_list_3dplus
    ):

        for pattern, density, seeds \
                in pattern_density_list_3dplus:

            targets_generated = \
                pattern2ipv6s_count(
                    pattern,
                    num_round * num2generate,
                    num2generate
                )

            targets_generated = \
                set(targets_generated) - input_seeds

            len_origin = len(all_targets)

            all_targets.update(targets_generated)

            num_generated = \
                len(all_targets) - len_origin

            total_budget -= num_generated

            if total_budget <= 0:
                break

        num_round += 1

    output_filename = \
        output_dir + f'target{budget}'

    write_list2file(
        all_targets,
        output_filename
    )

    print(
        get_currentime(),
        'generate targets done'
    )

    return all_targets


# ============================================================
# 6. 修改后的 main2
# ============================================================


# ============================================================
# NEW: Dynamic Probe Function
# ============================================================

def run_zmap_probe(target_list):
    """
    Call ZMap to probe target list using ICMPv6.
    :param target_list: list of IPv6 addresses to probe
    :return: list of active IPv6 addresses (standardized format)
    """
    if not target_list:
        print("[ZMap] Target list is empty, skipping probe.")
        return []

    # Write targets to temp file (one per line)
    with open(ZMAP_TEMP_TARGET_FILE, 'w') as f:
        for t in target_list:
            f.write(str(t) + "\n")

    print("[ZMap] Written %d targets to %s, starting ZMap..." % (
        len(target_list), ZMAP_TEMP_TARGET_FILE))

    # Build ZMap command
    cmd = [
        "sudo", "zmap",
        "--ipv6-source-ip", ZMAP_SOURCE_IP,
        "--ipv6-target-file", ZMAP_TEMP_TARGET_FILE,
        "-M", ZMAP_MODULE,
        "-r", str(ZMAP_RATE),
        "-o", ZMAP_OUTPUT_FILE,
    ]

    print("[ZMap] Executing: %s" % " ".join(cmd))

    try:
        process = subprocess.run(
            cmd,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
    except subprocess.CalledProcessError as e:
        print("[ZMap] Execution failed: %s" % e)
        print("[ZMap] Stderr: %s" % e.stderr)
        return []
    except FileNotFoundError:
        print("[ZMap] ZMap not found. Please check installation.")
        return []

    # Read results from output file
    active_addrs = []
    if os.path.exists(ZMAP_OUTPUT_FILE):
        with open(ZMAP_OUTPUT_FILE, 'r') as f:
            for line in f:
                addr = line.strip()
                if addr:
                    try:
                        # Standardize IPv6 format using ipaddress module
                        standardized = str(ipaddress.IPv6Address(addr))
                        active_addrs.append(standardized)
                    except ValueError:
                        print("[ZMap] Warning: invalid IPv6 address: %s" % addr)
        print("[ZMap] Probe complete, found %d active addresses." % len(active_addrs))
    else:
        print("[ZMap] Warning: output file %s not found." % ZMAP_OUTPUT_FILE)

    return active_addrs




def run_6subpattern_round(
        seed_file,
        dir_base,
        th=256,
        num_freed=32,
        NUM_PROCESS=10,
        indicator_func=mvc,
        subpattern_freed=3,
        adaptive_beta=False,
        beta_candidates=None,
        density_weight=0.5):
    """
    Run the full 6Subpattern mining pipeline on a given seed file.
    This includes: adaptive beta selection (optional) -> space partition
    -> subpattern mining -> build density list.

    :param seed_file: path to seed file (one IPv6 per line)
    :param dir_base: base directory for output files
    :param th: fixed beta threshold (used if adaptive_beta=False)
    :param num_freed: max free dimensions for patterns to be kept
    :param NUM_PROCESS: number of parallel processes for subpattern mining
    :param indicator_func: space partition indicator function
    :param subpattern_freed: subpattern free dimension threshold
    :param adaptive_beta: whether to use adaptive beta selection
    :param beta_candidates: candidate beta values
    :param density_weight: weight for density in adaptive selection (alpha)
    :return: density_list (sorted by density descending)
    """
    print("\n")
    print("=" * 92)
    print("6Subpattern Mining Round")
    print("=" * 92)

    # Read seed set
    hitlist_compressed = read_big_file(seed_file)
    hitlist_exploded = []
    _bad_seeds = 0
    for x in hitlist_compressed:
        _h = ipv62hexstr(x)
        if isinstance(_h, str) and len(_h) == 32:
            hitlist_exploded.append(_h)
        else:
            _bad_seeds += 1
    if _bad_seeds:
        print("[WARN] dropped %d malformed seeds "
              "(non-str / NaN / bad length)" % _bad_seeds)

    print("[Mining] Read %d seeds from %s" % (
        len(hitlist_exploded), seed_file))

    density_list = []

    # Space partition + adaptive beta + subpattern mining
    s = time.time()

    loginfo = (
        '%s read hitlist %s done, '
        'target num %s, time cost %ss'
        % (
            get_currentime(),
            seed_file,
            len(hitlist_exploded),
            time.time() - s
        )
    )
    print(loginfo)

    # Adaptive beta selection or fixed beta
    if adaptive_beta:
        (
            th,
            seed_regions,
            beta_records
        ) = select_adaptive_beta_v3(
            hitlist_exploded=hitlist_exploded,
            indicator_func=indicator_func,
            beta_candidates=beta_candidates,
            result_dir=dir_base,
            density_weight=density_weight
        )
    else:
        print("[Fixed Beta] beta = %s" % th)
        s2 = time.time()
        try:
            seed_regions = space_partition(
                exploded_hitlist=hitlist_exploded,
                th=th,
                func=indicator_func
            )
        except ValueError as e:
            print(
                "[ERROR] space_partition failed (fixed beta): %s" % e
            )
            import traceback
            traceback.print_exc()
            seed_regions = [(hitlist_exploded, 0.0, hitlist_exploded)]
            print(
                "[WARN] Using fallback partition "
                "(%d seeds in 1 region)" % len(hitlist_exploded)
            )
        print(
            "[%s] space partition done, "
            "seed regions num %s, "
            "time cost %ss"
            % (
                get_time_now(),
                len(seed_regions),
                time.time() - s2
            )
        )

    # Output seed regions
    filename_seedRegions_out = os.path.join(
        dir_base,
        'seed_regions.th%s.txt' % th
    )
    seed_regions = output_seed_regions(
        seed_regions,
        filename_seedRegions_out,
        return_density_list=True
    )

    # Subpattern Mining (parallel)
    filename_pattern_jsonout = os.path.join(
        dir_base,
        'seed_regions*.th%s.json' % th
    )

    num_seedRegion_per_process = \
        int(len(seed_regions) / NUM_PROCESS) + 1

    pool = multiprocessing.Pool(NUM_PROCESS)
    results = []

    for i in range(0, NUM_PROCESS):
        start = i * num_seedRegion_per_process
        end = (i + 1) * num_seedRegion_per_process
        group_seed_regions = seed_regions[start:end]
        group_id = i
        r = pool.apply_async(
            process_find_subpattern6,
            (
                group_seed_regions,
                group_id,
                filename_pattern_jsonout,
                subpattern_freed
            )
        )
        results.append(r)

    pool.close()
    pool.join()

    jsonlist = []
    for r in results:
        outjsons = r.get()
        jsonlist.append(outjsons)

    # Build final density list
    print("[%s] get_density list start" % get_time_now())
    density_list = format_subpatternJsonList(
        jsonlist,
        seed_regions,
        num_freed=num_freed
    )
    print("[%s] get_density list done, total %d patterns" % (
        get_time_now(), len(density_list)))

    return density_list


# ============================================================
# NEW: Merge two density lists (dedup + sort by density desc)
# ============================================================

def merge_density_lists(list1, list2, used_patterns=None):
    """
    Merge two density lists, remove duplicate patterns, filter out used patterns,
    and sort by density descending.

    :param list1: first density list [(pattern, density, seeds), ...]
    :param list2: second density list [(pattern, density, seeds), ...]
    :param used_patterns: set of patterns already expanded, will be excluded from result
    :return: merged density list sorted by density descending
    """
    if used_patterns is None:
        used_patterns = set()

    merged = []
    patterns_seen = set()

    # Add all from list1 (skip used patterns)
    for pattern, density, seeds in list1:
        if pattern in used_patterns:
            continue
        if pattern not in patterns_seen:
            merged.append((pattern, density, seeds))
            patterns_seen.add(pattern)

    # Add from list2 (skip duplicates and used patterns)
    for pattern, density, seeds in list2:
        if pattern in used_patterns:
            continue
        if pattern not in patterns_seen:
            merged.append((pattern, density, seeds))
            patterns_seen.add(pattern)

    # Sort by density descending
    merged = sorted(
        merged,
        key=lambda x: x[1],
        reverse=True
    )

    skipped = len(used_patterns)
    print("[Merge] Merged lists: list1=%d, list2=%d, result=%d patterns (used_patterns filtered=%d)" % (
        len(list1), len(list2), len(merged), skipped))

    return merged


# ============================================================
# NEW: Target generation with pattern usage tracking
# ============================================================

def process_generate_targets_with_tracking(
        output_dir: str,
        pattern_density_list: list,
        budget=10**6,
        input_seeds={},
        used_patterns=None,
        probed_set=None,
        pattern_cursor=None):
    """
    Generate targets from pattern density list with tracking of
    used patterns, probed addresses, and per-pattern cursor.

    Patterns that have been used in previous rounds will be skipped.
    Addresses already in probed_set will be filtered out.
    pattern_cursor tracks generation position per pattern to avoid waste.

    :param output_dir: output directory
    :param pattern_density_list: density list sorted by density descending
    :param budget: target budget for this round
    :param input_seeds: set of original seed addresses to exclude
    :param used_patterns: set of patterns already used in previous rounds
    :param probed_set: set of all addresses ever probed (global dedup)
    :param pattern_cursor: dict mapping pattern -> next generation index
    :return: (all_targets_set, round_used_patterns)
    """
    input_seeds = set(input_seeds)
    if used_patterns is None:
        used_patterns = set()
    if probed_set is None:
        probed_set = set()
    if pattern_cursor is None:
        pattern_cursor = {}

    total_budget = budget
    patterns_generated = set()
    pattern_density_list_3dplus = []
    all_targets = set()
    round_used = set()

    # --------------------------------------------------------
    # Generate <= 3 free-dimension patterns
    # --------------------------------------------------------
    while total_budget > 0:
        progress = False
        for pattern, density, seeds in pattern_density_list:
            if total_budget <= 0:
                break

            if density == 1.0:
                continue

            pfreed = pattern.count('*')

            if pfreed > 3:
                pattern_density_list_3dplus.append(
                    (pattern, density, seeds)
                )
                continue

            # Skip patterns already used in previous rounds
            if pattern in used_patterns:
                continue

            # Skip patterns used in this round
            if pattern in round_used:
                continue

            patterns_generated.add(pattern)
            round_used.add(pattern)

            targets_generated = pattern2ipv6s_simple(pattern)
            targets_generated = set(targets_generated) - input_seeds

            len_origin = len(all_targets)
            all_targets.update(targets_generated)
            budget_cost = len(all_targets) - len_origin
            total_budget -= budget_cost

            if total_budget <= 0:
                break

        print(
            '3d pattern done, budget left',
            total_budget
        )

        # Safety check
        if not patterns_generated:
            break

        break

    # --------------------------------------------------------
    # Generate > 3 free-dimension patterns (with cursor)
    # --------------------------------------------------------
    num_round = 0
    num2generate = 256 if total_budget > 1 * K else 16
    pattern_density_list_3dplus.sort(
        key=lambda x: x[1],
        reverse=True
    )

    while (total_budget > 0 and pattern_density_list_3dplus):
        for pattern, density, seeds in pattern_density_list_3dplus:
            if total_budget <= 0:
                break

            # Skip patterns already used
            if pattern in used_patterns:
                continue

            # Use cursor to continue from last position
            cursor_pos = pattern_cursor.get(pattern, 0)
            targets_generated = pattern2ipv6s_count(
                pattern,
                cursor_pos * num2generate,
                num2generate
            )
            targets_generated = set(targets_generated) - input_seeds

            len_origin = len(all_targets)
            all_targets.update(targets_generated)
            num_generated = len(all_targets) - len_origin
            total_budget -= num_generated

            # Update cursor
            pattern_cursor[pattern] = cursor_pos + 1

            if total_budget <= 0:
                break

        num_round += 1

    # --------------------------------------------------------
    # Filter by probed_set (global dedup)
    # --------------------------------------------------------
    final_targets = set()
    newly_probed = set()
    for t in all_targets:
        if t not in probed_set:
            final_targets.add(t)
            newly_probed.add(t)

    # Update probed_set with newly probed addresses
    probed_set.update(newly_probed)

    # Mark used patterns for next round
    for p in round_used:
        used_patterns.add(p)

    output_filename = output_dir + 'target' + str(budget)
    write_list2file(final_targets, output_filename)

    print(
        get_currentime(),
        'generate targets done, total %d targets (after probed_set filter)' % len(final_targets)
    )

    return final_targets


def main2(
        dir_base,
        seed_file,
        budget=10**6,
        th=256,
        num_freed=32,
        strategy='2',
        start_input='0',
        NUM_PROCESS=10,
        indicator_func=mvc,
        subpattern_freed=3,
        adaptive_beta=False,
        beta_candidates=None,
        density_weight=0.5):

    '''
    Parameters:

        num_freed:
            patterns whose free dimensions >
            num_freed will not be used.

        th:
            original fixed threshold.

        adaptive_beta:
            False:
                use fixed beta = th.

            True:
                automatically select beta according
                to Pattern Density + Seed Coverage.

        beta_candidates:
            candidate beta values.

            Default:
                [16,32,64,128,256,512,1024]

        start_input:
            0:
                start from reading hitlist

            1:
                start from reading seed regions

            2:
                start from reading density list

        strategy:
            '1':
                dynamic generation

            '2':
                static generation

            '3':
                static generation +
                refined patterns
    '''

    filename_hitlist_read = seed_file

    # ========================================================
    # Read seed set
    # ========================================================

    hitlist_compressed = \
        read_big_file(seed_file)

    hitlist_exploded = []
    _bad_seeds = 0
    for x in hitlist_compressed:
        _h = ipv62hexstr(x)
        if isinstance(_h, str) and len(_h) == 32:
            hitlist_exploded.append(_h)
        else:
            _bad_seeds += 1
    if _bad_seeds:
        print("[WARN] dropped %d malformed seeds "
              "(non-str / NaN / bad length)" % _bad_seeds)

    write_list2file(
        hitlist_exploded,
        seed_file + '.exploded.txt'
    )

    input_seeds = hitlist_exploded

    density_list = []

    # ========================================================
    # Original mode:
    # start from density list
    # ========================================================

    if start_input == '2':

        print(
            get_currentime(),
            'start from reading density_list'
        )

        filename_densityList = os.path.join(
            dir_base,
            'density_list.sorted.txt'
        )

        density_list = read_densityList(
            filename_densityList
        )

        density_list = sorted(
            density_list,
            key=lambda x: x[1],
            reverse=True
        )

        density_list_noduplicate = []

        patterns = set()

        for pattern, density, seeds in density_list:

            if pattern in patterns:
                continue

            density_list_noduplicate.append(
                (pattern, density, seeds)
            )

            patterns.add(pattern)

        print(
            'read',
            filename_densityList,
            'done, reduce len',
            len(density_list),
            '->',
            len(density_list_noduplicate)
        )

        density_list = density_list_noduplicate

    # ========================================================
    # Original mode:
    # start from seed region file
    # ========================================================

    if start_input == '1':

        print(
            'start from read seed_regions #############'
        )

        filename_densityList = \
            dir_base + \
            'seed_regions.th%s.txt' % th

        density_list = read_densityList(
            filename_densityList
        )

        density_list = sorted(
            density_list,
            key=lambda x: x[1],
            reverse=True
        )

        density_list_noduplicate = []

        patterns = set()

        for pattern, density, seeds in density_list:

            if pattern in patterns:
                continue

            density_list_noduplicate.append(
                (pattern, density, seeds)
            )

            patterns.add(pattern)

        print(
            'read',
            filename_densityList,
            'done, reduce len',
            len(density_list),
            '->',
            len(density_list_noduplicate)
        )

        density_list = density_list_noduplicate

    # ========================================================
    # Space partition + pattern mining
    # ========================================================

    if start_input == '0' or not density_list:

        print(
            get_currentime(),
            'start...'
        )

        s = time.time()

        loginfo = (
            '%s read hitlist %s done, '
            'target num %s, time cost %ss'
            % (
                get_currentime(),
                filename_hitlist_read,
                len(hitlist_exploded),
                time.time() - s
            )
        )

        print(loginfo)

        # ====================================================
        # NEW: Adaptive beta selection
        # ====================================================

        if adaptive_beta:

            (
                th,
                seed_regions,
                beta_records
            ) = select_adaptive_beta_v3(
                hitlist_exploded=hitlist_exploded,
                indicator_func=indicator_func,
                beta_candidates=beta_candidates,
                result_dir=dir_base,
                density_weight=density_weight
            )

        else:

            # =================================================
            # ORIGINAL: fixed beta
            # =================================================

            print(
                '[Fixed Beta] beta = %s'
                % th
            )

            s = time.time()

            try:
                seed_regions = space_partition(
                    exploded_hitlist=hitlist_exploded,
                    th=th,
                    func=indicator_func
                )
            except ValueError as e:
                print(
                    '[ERROR] space_partition failed: %s' % e
                )
                import traceback
                traceback.print_exc()
                seed_regions = [(hitlist_exploded, 0.0, hitlist_exploded)]
                print(
                    '[WARN] Using fallback partition '
                    '(%d seeds in 1 region)' % len(hitlist_exploded)
                )

            print(
                '[%s] space partition done, '
                'seed regions num %s, '
                'time cost %ss'
                % (
                    get_time_now(),
                    len(seed_regions),
                    time.time() - s
                )
            )

        # ====================================================
        # Output seed regions
        # ====================================================

        filename_seedRegions_out = os.path.join(
            dir_base,
            f'seed_regions.th{th}.txt'
        )

        seed_regions = output_seed_regions(
            seed_regions,
            filename_seedRegions_out,
            return_density_list=True
        )

        # ====================================================
        # Subpattern Mining
        # ====================================================

        filename_pattern_jsonout = os.path.join(
            dir_base,
            f'seed_regions*.th{th}.json'
        )

        num_seedRegion_per_process = \
            int(len(seed_regions) / NUM_PROCESS) + 1

        pool = multiprocessing.Pool(
            NUM_PROCESS
        )

        results = []

        for i in range(0, NUM_PROCESS):

            start = \
                i * num_seedRegion_per_process

            end = \
                (i + 1) * num_seedRegion_per_process

            group_seed_regions = \
                seed_regions[start:end]

            group_id = i

            r = pool.apply_async(
                process_find_subpattern6,
                (
                    group_seed_regions,
                    group_id,
                    filename_pattern_jsonout,
                    subpattern_freed
                )
            )

            results.append(r)

        pool.close()

        pool.join()

        jsonlist = []

        for r in results:

            outjsons = r.get()

            jsonlist.append(outjsons)

        # ====================================================
        # Build final density list
        # ====================================================

        print(
            '[%s] get_density list start'
            % get_time_now()
        )

        density_list = \
            format_subpatternJsonList(
                jsonlist,
                seed_regions,
                num_freed=num_freed
            )

        print(
            '[%s] get_density list done'
            % get_time_now()
        )

        filename_densityList = os.path.join(
            dir_base,
            'density_list.sorted.txt'
        )

        write_densityList2file(
            density_list,
            filename_densityList
        )

    # ========================================================
    # Strategy 2:
    # No Pattern Refining
    # ========================================================

    if '2' in strategy:

        dir_targets = \
            dir_base + 'norefinement/'

        if not os.path.exists(dir_targets):

            os.makedirs(dir_targets)

        p = multiprocessing.Process(
            target=process_generate_targets_simple2v2,
            args=(
                dir_targets,
                density_list,
                budget,
                input_seeds
            )
        )

        p.start()

        p.join()

    # ========================================================
    # Strategy 3:
    # Pattern Refining
    # ========================================================

    if '3' in strategy:

        filename_refinePattern = \
            'pattern.refine.txt'

        dir_refine = \
            dir_base + 'refinement/'

        if not os.path.exists(dir_refine):

            os.makedirs(dir_refine)

        p = multiprocessing.Process(
            target=process_generate_refine_targets_simple2,
            args=(
                dir_refine,
                density_list,
                dir_base + filename_refinePattern,
                budget,
                input_seeds,
                start_input
            )
        )

        p.start()

        p.join()


# ============================================================
# 7. Main
# ============================================================


# ============================================================
# NEW: Iterative main with Dynamic probing
# ============================================================

def main2_iterative(
        dir_base,
        seed_file,
        budget=10**6,
        th=256,
        num_freed=32,
        NUM_PROCESS=10,
        indicator_func=mvc,
        subpattern_freed=3,
        adaptive_beta=False,
        beta_candidates=None,
        density_weight=0.5,
        num_rounds=10,
        probe_result_file=None):
    """
    Iterative version of main2 with ZMap probing.

    Second Innovation:
    - Run N rounds (default 10) of iterative exploration.
    - Each round:
        Step 1: Generate targets from current pattern file (budget / num_rounds)
                using patterns sorted by density descending.
                Patterns already used in previous rounds are skipped.
        Step 2: Probe generated targets using ZMap (ICMPv6).
                New active addresses become temporary seed set.
        Step 3: Run 6Subpattern on new active addresses
                (adaptive beta selection -> space partition -> subpattern mining).
        Step 4: Merge newly mined patterns into global pattern file.
    - Pattern file is always sorted by density descending.
    - Used patterns are tracked and never reused, preventing duplicate generation.

    Parameters:
        dir_base: base output directory
        seed_file: initial seed file path
        budget: total address budget (default 10^6)
        th: fixed beta threshold (if adaptive_beta=False)
        num_freed: max free dimensions for patterns
        NUM_PROCESS: parallel processes for subpattern mining
        indicator_func: space partition indicator function
        subpattern_freed: subpattern free dimension threshold
        adaptive_beta: use adaptive beta selection
        beta_candidates: candidate beta values
        density_weight: density weight for adaptive selection (alpha)
        num_rounds: number of iteration rounds (default 10)
        probe_result_file: optional file path for probe results.
                          If provided, probe results are read from this file
                          instead of calling ZMap. Each line should be a
                          compressed IPv6 address.
    """
    budget_per_round = budget // num_rounds

    print("=" * 92)
    print("Iterative 6Subpattern with ZMap Probing")
    print("=" * 92)
    print("Total budget: %d" % budget)
    print("Budget per round: %d" % budget_per_round)
    print("Number of rounds: %d" % num_rounds)
    print("Adaptive beta: %s" % adaptive_beta)
    print("Probe result file: %s" % probe_result_file)
    print("=" * 92)

    # Create output directory
    os.makedirs(dir_base, exist_ok=True)

    # ============================================================
    # Step 0: Initial 6Subpattern on seed set
    # ============================================================
    print("\n")
    print("=" * 92)
    print("Step 0: Initial 6Subpattern on seed set")
    print("=" * 92)

    # Save initial seeds to a temp file for the mining function
    seed_tmp_file = os.path.join(dir_base, "initial_seeds.txt")
    hitlist_compressed = read_big_file(seed_file)
    with open(seed_tmp_file, 'w') as f:
        for addr in hitlist_compressed:
            f.write(str(addr) + "\n")

    # Run initial mining
    global_density_list = run_6subpattern_round(
        seed_file=seed_tmp_file,
        dir_base=dir_base,
        th=th,
        num_freed=num_freed,
        NUM_PROCESS=NUM_PROCESS,
        indicator_func=indicator_func,
        subpattern_freed=subpattern_freed,
        adaptive_beta=adaptive_beta,
        beta_candidates=beta_candidates,
        density_weight=density_weight
    )

    # Save initial density list
    initial_density_file = os.path.join(dir_base, "density_list.sorted.txt")
    write_densityList2file(global_density_list, initial_density_file)
    print("[Initial] Saved %d patterns to density list." % len(global_density_list))

    # Read input seeds for exclusion
    input_seeds_set = set(hitlist_compressed)

    # Track used patterns (patterns that have been expanded to generate targets)
    used_patterns = set()

    # === 新活跃地址去重: 原始种子集(标准化) ===
    original_seed_set = set()
    for addr in hitlist_compressed:
        normalized = norm_ipv6(addr)
        if normalized:
            original_seed_set.add(normalized)
    print("[State] Original seed set (standardized): %d addresses" % len(original_seed_set))

    # === 状态持久化: 加载/初始化 ===
    state_path = os.path.join(dir_base, "iterative_state.json")
    state = load_iterative_state(state_path)
    used_patterns = state['used_patterns']
    probed_set = state['probed_set']
    pattern_cursor = state['pattern_cursor']
    processed_seed_set = state['processed_seed_set'] | original_seed_set

    print("[State] Loaded state: used_patterns=%d, probed_set=%d, processed_seed_set=%d" % (
        len(used_patterns), len(probed_set), len(processed_seed_set)))

    # === 全局追踪变量 ===
    total_probed = len(probed_set)
    all_active_set = set()
    round_stats = []

    # ============================================================
    # Step 1-4: Iterative rounds
    # ============================================================
    for round_id in range(1, num_rounds + 1):
        print("\n")
        print("=" * 92)
        print("=== Round %d / %d ===" % (round_id, num_rounds))
        print("=" * 92)

        round_dir = os.path.join(dir_base, "round_%d" % round_id)
        os.makedirs(round_dir, exist_ok=True)

        # --- Step 1: Generate targets from pattern file ---
        print("[Round %d] Step 1: Generating targets (budget=%d)..." % (
            round_id, budget_per_round))

        targets = process_generate_targets_with_tracking(
            output_dir=round_dir + "/",
            pattern_density_list=global_density_list,
            budget=budget_per_round,
            input_seeds=input_seeds_set,
            used_patterns=used_patterns,
            probed_set=probed_set,
            pattern_cursor=pattern_cursor
        )

        if not targets:
            print("[Round %d] Warning: no new targets generated. "
                  "All patterns may have been exhausted." % round_id)
            break

        # Save generated targets
        target_file = os.path.join(round_dir, "generated_targets.txt")
        with open(target_file, 'w') as f:
            for t in targets:
                f.write(str(t) + "\n")
        print("[Round %d] Generated %d targets" % (round_id, len(targets)))

        # --- Step 2: Probe targets ---
        print("[Round %d] Step 2: Probing targets..." % round_id)

        if probe_result_file is not None:
            # Read probe results from file
            active_addresses = []
            if os.path.exists(probe_result_file):
                with open(probe_result_file, 'r') as f:
                    for line in f:
                        addr = line.strip()
                        if addr:
                            try:
                                standardized = str(ipaddress.IPv6Address(addr))
                                active_addresses.append(standardized)
                            except ValueError:
                                pass
            print("[Round %d] Read %d active addresses from file" % (
                round_id, len(active_addresses)))
        else:
            # Call ZMap to probe
            active_addresses = run_zmap_probe(list(targets))

        if not active_addresses:
            print("[Round %d] Warning: no active addresses found. "
                  "Skipping mining for this round." % round_id)
            continue

        # === 新活跃地址过滤: 剔除原始种子和历史种子 ===
        new_active_for_mining = []
        for addr in active_addresses:
            normalized = norm_ipv6(addr)
            if not normalized:
                continue
            # 剔除原始种子集中的地址
            if normalized in original_seed_set:
                continue
            # 剔除之前轮次已经作为种子处理过的地址
            if normalized in processed_seed_set:
                continue
            new_active_for_mining.append(normalized)
            processed_seed_set.add(normalized)

        print("[Round %d] After filtering original/processed seeds: %d new seeds for mining" % (
            round_id, len(new_active_for_mining)))

        # 如果没有新种子，跳过挖掘但仍记录探测结果
        if not new_active_for_mining:
            print("[Round %d] No new seeds after filtering, skipping mining." % round_id)
            # 仍然保存活跃地址文件
            active_file = os.path.join(round_dir, "active_addresses.txt")
            with open(active_file, 'w') as f:
                for addr in active_addresses:
                    f.write(str(addr) + "\n")
            # 将本轮探测的地址加入 probed_set
            for addr in active_addresses:
                normalized = norm_ipv6(addr)
                if normalized:
                    probed_set.add(normalized)
            total_probed += len(targets)
            round_stats.append((round_id, len(targets), 0, 0.0, "NO_NEW_SEED"))
            # 保存状态
            save_iterative_state(state_path, used_patterns, probed_set, pattern_cursor, processed_seed_set)
            continue

        # Save active addresses
        active_file = os.path.join(round_dir, "active_addresses.txt")
        with open(active_file, 'w') as f:
            for addr in active_addresses:
                f.write(str(addr) + "\n")

        print("[Round %d] Found %d active addresses" % (
            round_id, len(active_addresses)))

        # 将本轮所有探测地址加入 probed_set
        for addr in active_addresses:
            normalized = norm_ipv6(addr)
            if normalized:
                probed_set.add(normalized)
        total_probed += len(targets)

        # --- Step 3: Run 6Subpattern on new active addresses ---
        print("[Round %d] Step 3: Running 6Subpattern on new active addresses..." % round_id)

        # Save active addresses to temp file
        active_tmp_file = os.path.join(round_dir, "active_seeds.txt")
        with open(active_tmp_file, 'w') as f:
            for addr in active_addresses:
                f.write(str(addr) + "\n")

        # Run mining on new active addresses
        new_density_list = run_6subpattern_round(
            seed_file=active_tmp_file,
            dir_base=round_dir,
            th=th,
            num_freed=num_freed,
            NUM_PROCESS=NUM_PROCESS,
            indicator_func=indicator_func,
            subpattern_freed=subpattern_freed,
            adaptive_beta=adaptive_beta,
            beta_candidates=beta_candidates,
            density_weight=density_weight
        )

        print("[Round %d] Mined %d new patterns" % (round_id, len(new_density_list)))

        # --- Step 4: Merge new patterns into global pattern file ---
        print("[Round %d] Step 4: Merging new patterns..." % round_id)

        global_density_list = merge_density_lists(
            global_density_list, new_density_list, used_patterns=used_patterns
        )

        # Save updated global density list
        updated_density_file = os.path.join(round_dir, "density_list.sorted.txt")
        write_densityList2file(global_density_list, updated_density_file)

        print("[Round %d] Global pattern count: %d" % (
            round_id, len(global_density_list)))

        # 计算本轮命中率
        round_hit = len(active_addresses)
        round_rate = round_hit / len(targets) * 100 if targets else 0.0
        round_stats.append((round_id, len(targets), round_hit, round_rate, "OK"))
        print("[Round %d] Hit rate: %d/%d = %.4f%%" % (
            round_id, round_hit, len(targets), round_rate))

        # 保存迭代状态（跨轮持久化）
        save_iterative_state(state_path, used_patterns, probed_set, pattern_cursor, processed_seed_set)

    # ============================================================
    # Final: Save results
    # ============================================================
    print("\n")
    print("=" * 92)
    print("All rounds completed!")
    print("=" * 92)
    print("Final pattern count: %d" % len(global_density_list))

    # Save final density list
    final_density_file = os.path.join(dir_base, "density_list_final.txt")
    write_densityList2file(global_density_list, final_density_file)
    print("Final density list saved to %s" % final_density_file)

    # ============================================================
    # 命中率汇总统计
    # ============================================================
    print("\n")
    print("=" * 92)
    print("Hit Rate Summary")
    print("=" * 92)

    # 合并所有轮的候选地址和活跃地址
    all_targets_set = set()
    all_active_final = set()
    for rid in range(1, num_rounds + 1):
        round_dir_path = os.path.join(dir_base, "round_%d" % rid)
        target_f = os.path.join(round_dir_path, "generated_targets.txt")
        active_f = os.path.join(round_dir_path, "active_addresses.txt")
        if os.path.exists(target_f):
            for ip in load_ip_file(target_f):
                all_targets_set.add(ip)
        if os.path.exists(active_f):
            for ip in load_ip_file(active_f):
                all_active_final.add(ip)

    unique_target_cnt = len(all_targets_set)
    unique_active_cnt = len(all_active_final)

    # 打印每轮统计表
    print("%-8s %-12s %-12s %-14s %-12s" % ("Round", "Probed", "Active", "HitRate(%)", "Status"))
    print("-" * 60)
    for r in round_stats:
        print("%-8d %-12d %-12d %-14.4f %-12s" % (r[0], r[1], r[2], r[3], r[4]))
    print("-" * 60)

    overall_rate_vs_probed = unique_active_cnt / total_probed * 100 if total_probed else 0.0
    overall_rate_vs_unique_target = unique_active_cnt / unique_target_cnt * 100 if unique_target_cnt else 0.0
    overall_rate_vs_budget = unique_active_cnt / budget * 100 if budget else 0.0

    print("TotalProbed(含历史)=%d" % total_probed)
    print("UniqueTargets(合并去重)=%d" % unique_target_cnt)
    print("UniqueActive(合并去重)=%d" % unique_active_cnt)
    print("HitRateVsTotalProbed=%.4f%%" % overall_rate_vs_probed)
    print("HitRateVsUniqueTarget=%.4f%%" % overall_rate_vs_unique_target)

    # 保存命中率汇总文件
    summary_path = os.path.join(dir_base, "hit_rate_summary.txt")
    with open(summary_path, 'w', encoding='utf-8') as f:
        f.write("Round\tProbed\tActive\tHitRate(%)\tStatus\n")
        for r in round_stats:
            f.write("%d\t%d\t%d\t%.4f\t%s\n" % (r[0], r[1], r[2], r[3], r[4]))
        f.write("\n")
        f.write("TotalProbed=%d\n" % total_probed)
        f.write("UniqueTargets=%d\n" % unique_target_cnt)
        f.write("UniqueActive=%d\n" % unique_active_cnt)
        f.write("HitRateVsTotalProbed=%.4f\n" % overall_rate_vs_probed)
        f.write("HitRateVsUniqueTarget=%.4f\n" % overall_rate_vs_unique_target)

    print("Hit rate summary saved to %s" % summary_path)
    print("=" * 92)


if __name__ == '__main__':
    # ============================================================
    # Mode 2: Iterative execution with Dynamic probing
    # ============================================================
    # Configure parameters:
    #   - budget: total address budget (default 10^6)
    #   - num_rounds: number of iteration rounds (default 10)
    #   - seed_file: path to initial seed file
    #   - dir_base: output directory
    #   - probe_result_file: optional, if set reads probe results from file
    #                        instead of calling ZMap automatically
    #   - adaptive_beta: whether to use adaptive beta selection
    #   - beta_candidates: candidate beta values for adaptive selection
    #   - density_weight: alpha weight for density in adaptive selection

    budget = 30000000
    base_dir = './data/'
    seed_file = base_dir + 'seed_S3.txt'
    process_number = 3
    freed = 6
    threshold = 256
    func = mvc
    sfd = 3
    beta_candidates = [16, 32, 64, 128, 256, 512, 1024]
    density_weight = 0.3
    num_rounds = 100

    # To use Dynamic probing (default):
    # Set probe_result_file=None (or omit it)
    # Ensure zmap is installed and user has sudo privileges

    # To use file-based probe results (for testing/debugging):
    # probe_result_file = 'my_probe_results.txt'
    # (Each line should be a compressed IPv6 address)

    main2_iterative(
        dir_base=base_dir,
        seed_file=seed_file,
        budget=budget,
        th=threshold,
        num_freed=freed,
        NUM_PROCESS=process_number,
        indicator_func=func,
        subpattern_freed=sfd,
        adaptive_beta=True,
        beta_candidates=beta_candidates,
        density_weight=density_weight,
        num_rounds=num_rounds
        # probe_result_file=None,  # Use ZMap probing (default)
        # probe_result_file='probe_results.txt',  # Or use file-based probing
    )

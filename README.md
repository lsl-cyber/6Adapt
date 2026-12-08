# 6Adapt


## Overview

6Adapt combines an Adaptive-Threshold Divisive Hierarchical Clustering (ADHC), 
a pattern mining stage, and an iterative generate-and-probe loop. The workflow 
consists of three main stages:


1.  **ADHC space partition**
    The divisive clustering split threshold β is chosen from the seed set
    itself rather than fixed by hand. Using the selected β, the seed addresses 
    (expanded to 32 hexadecimal nibbles) are partitioned top-down by a 
    recursive divisive procedure. At each node the indicator function (MVC 
    by default) splits along the free dimension with the fewest distinct values, 
    until a region contains no more than β seeds. 

2.  **Pattern mining**
    Within each seed region, additional subpatterns are mined by relaxing up
    to a bounded number of dimensions, so that address patterns generalize
    beyond the exact clustering boundaries. Candidate patterns are filtered by
    a maximum free-dimension limit, scored by density, and merged into a
    single pattern file sorted by density descending.

3.  **Iterative generation and probing**
    Over several rounds, target addresses are generated from the current
    pattern file according to the per-round budget and probed with ZMap
    (ICMPv6). Newly observed active addresses are re-mined with 6Subpattern,
    and the newly discovered patterns are merged back into the global pattern
    file. Patterns already used are never reused, so each round explores new
    address space.


## Project Structure

``` text
6Adapt/
├── 6Adapt.py            
├── space_partition.py   
├── pattern.py           
├── pattern_refine.py    
├── myio.py              
├── myipv6.py            
├── mytime.py            
└── data/
    └── seed_S3.txt     
```


## Requirements

The mining and clustering pipeline uses only the Python standard library,
including `os`, `json`, `time`, `queue`, `collections`, `multiprocessing`,
`subprocess`, and `ipaddress`. 

Live probing in the iterative loop uses ZMap:

-   ZMap, for ICMPv6 scanning
-   `sudo` privileges, because ZMap is invoked with elevated permissions



## 1. Data Preparation

The pipeline starts from a seed file containing one IPv6 address per line, in
compressed form:

``` text
2001:db8::1
2001:db8:abcd::5
2400:3200:baba::1
```

Seeds are typically harvested from public IPv6 Hitlists. Each address is read,
normalized to its compressed form, de-duplicated, and expanded into a 32-hex
nibble string for processing. Malformed entries (non-string, bad length, or
unparseable addresses) are dropped with a warning rather than aborting the run.



## 2. Adaptive Threshold (β) Selection and Space partition

When `adaptive_beta=True`, the split threshold β is selected automatically.

The partition is a top-down divisive procedure implemented in
`space_partition.py`. Seeds are expanded to 32 hex nibbles, and a queue-driven
recursion repeatedly splits each region along a free dimension chosen by an
indicator function:

-   `mvc` (default): split along the free dimension with the fewest distinct
    nibble values.
-   `max_covering`: split along the dimension that covers the most seeds.
-   `leftmost`: split along the leftmost free dimension.

A region stops being split once it holds no more than β seeds, or when no
further free dimension is available. The output of this stage is a list of seed
regions, each summarized by one wildcard pattern and its density.



## 3. Pattern Mining

Within each seed region, `pattern.py` mines additional subpatterns by relaxing
up to `subpattern_freed` dimensions, so that the resulting patterns generalize
beyond the exact clustering boundaries. Mining runs across `NUM_PROCESS`
parallel processes. Candidate patterns are then filtered by the maximum free
dimension limit (`num_freed`), de-duplicated, and collected into a density list
sorted by density descending, together with the original seed-region patterns.



## 4. Iterative Generation and Probing



Run:

``` bash
python 6Adapt.py
```



### Configuration reference

| Parameter | Meaning |
|-----------|---------|
| `budget` | total number of addresses to generate across all rounds |
| `seed_file` | initial seed file, one IPv6 address per line |
| `dir_base` | base output directory |
| `th` | fixed split threshold β, used when `adaptive_beta=False` |
| `num_freed` | maximum free dimensions for a pattern to be kept |
| `NUM_PROCESS` | number of parallel processes for pattern mining |
| `indicator_func` | ADHC split indicator (`mvc` / `max_covering` / `leftmost`) |
| `subpattern_freed` | subpattern relaxation depth for 6Subpattern mining |
| `adaptive_beta` | enable automatic β selection |
| `beta_candidates` | candidate β values for adaptive selection |
| `density_weight` | α, the density weight in the adaptive score |
| `num_rounds` | number of iterative rounds |
| `probe_result_file` | if set, read probe results from file instead of ZMap |

### ZMap configuration

Live probing settings are defined near the top of `6Adapt.py`:

``` text
ZMAP_MODULE      = icmp6_echoscan
ZMAP_RATE        = 10000
ZMAP_SOURCE_IP   = xxxx:xxxx::1   # replace with your own source address
ZMAP_OUTPUT_FILE = active_icmp.txt
```

Edit `ZMAP_SOURCE_IP` before running live scans.


## 6. Outputs

`main2_iterative` writes, under `dir_base`:

``` text
round_<r>/generated_targets.txt      # targets generated in round r
round_<r>/active_addresses.txt       # active addresses found in round r
round_<r>/density_list.sorted.txt    # global pattern file after round r
density_list_final.txt               # final merged pattern file
hit_rate_summary.txt                 # per-round and overall hit-rate statistics
iterative_state.json                 # cross-round state (used patterns, probed set, cursors)
adaptive_beta_v3_result.txt          # adaptive β scoring breakdown (when enabled)
```



```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon)
Intel Core i9-10900KF CPU 3.70GHz (Max: 3.90GHz), 1 CPU, 20 logical and 10 physical cores
.NET SDK 11.0.101
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  Job-WDNCLO : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3

IterationCount=15  IterationTime=250ms  LaunchCount=1  
WarmupCount=5  

```
| Method             | Mean     | Error    | StdDev   | Ratio | RatioSD | Allocated | Alloc Ratio |
|------------------- |---------:|---------:|---------:|------:|--------:|----------:|------------:|
| PlainYarp          | 183.6 μs | 32.58 μs | 30.48 μs |  1.03 |    0.23 |   5.58 KB |        1.00 |
| StaticKeyAttach    | 203.6 μs | 42.91 μs | 40.14 μs |  1.14 |    0.29 |   7.22 KB |        1.29 |
| OAuthCacheHit      | 214.4 μs | 72.51 μs | 67.83 μs |  1.20 |    0.42 |   7.68 KB |        1.38 |
| OAuthCacheHitScrub | 165.7 μs | 28.98 μs | 25.69 μs |  0.93 |    0.20 |   9.54 KB |        1.71 |
| SsePlain           | 186.8 μs | 23.02 μs | 21.53 μs |  1.04 |    0.20 |   7.13 KB |        1.28 |
| SseCredProx        | 354.5 μs | 58.86 μs | 52.17 μs |  1.98 |    0.43 |  19.98 KB |        3.58 |

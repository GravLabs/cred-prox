```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon)
Intel Core i9-10900KF CPU 3.70GHz (Max: 4.00GHz), 1 CPU, 20 logical and 10 physical cores
.NET SDK 11.0.101
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  Job-WDNCLO : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3

IterationCount=15  IterationTime=250ms  LaunchCount=1  
WarmupCount=5  

```
| Method             | Mean     | Error    | StdDev   | Ratio | RatioSD | Allocated | Alloc Ratio |
|------------------- |---------:|---------:|---------:|------:|--------:|----------:|------------:|
| PlainYarp          | 176.7 μs | 43.44 μs | 40.63 μs |  1.04 |    0.31 |   5.56 KB |        1.00 |
| StaticKeyAttach    | 219.1 μs | 46.68 μs | 41.38 μs |  1.30 |    0.35 |   7.21 KB |        1.30 |
| OAuthCacheHit      | 237.8 μs | 57.90 μs | 54.16 μs |  1.41 |    0.42 |   7.74 KB |        1.39 |
| OAuthCacheHitScrub | 239.9 μs | 60.80 μs | 56.87 μs |  1.42 |    0.43 |   9.54 KB |        1.72 |
| SsePlain           | 207.9 μs | 34.94 μs | 32.68 μs |  1.23 |    0.30 |   9.46 KB |        1.70 |
| SseCredProx        | 335.8 μs | 44.13 μs | 41.28 μs |  1.98 |    0.45 |  12.77 KB |        2.30 |

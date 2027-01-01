```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon)
Intel Core i9-10900KF CPU 3.70GHz (Max: 3.89GHz), 1 CPU, 20 logical and 10 physical cores
.NET SDK 11.0.101
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  Job-WDNCLO : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3

IterationCount=15  IterationTime=250ms  LaunchCount=1  
WarmupCount=5  

```
| Method             | Mean     | Error    | StdDev   | Ratio | RatioSD | Gen0   | Allocated | Alloc Ratio |
|------------------- |---------:|---------:|---------:|------:|--------:|-------:|----------:|------------:|
| PlainYarp          | 117.9 μs | 11.81 μs | 10.47 μs |  1.01 |    0.12 |      - |   5.56 KB |        1.00 |
| StaticKeyAttach    | 202.3 μs | 33.52 μs | 31.36 μs |  1.73 |    0.29 |      - |   7.22 KB |        1.30 |
| OAuthCacheHit      | 208.4 μs | 38.46 μs | 35.98 μs |  1.78 |    0.33 |      - |   7.69 KB |        1.38 |
| OAuthCacheHitScrub | 225.3 μs | 49.72 μs | 46.50 μs |  1.92 |    0.41 |      - |   9.54 KB |        1.71 |
| SsePlain           | 205.6 μs | 24.69 μs | 23.09 μs |  1.76 |    0.24 | 1.2755 |  12.73 KB |        2.29 |
| SseCredProx        | 278.0 μs | 48.35 μs | 45.23 μs |  2.37 |    0.42 |      - |  16.15 KB |        2.90 |

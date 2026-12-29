```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon)
Intel Core i9-10900KF CPU 3.70GHz (Max: 0.80GHz), 1 CPU, 20 logical and 10 physical cores
.NET SDK 11.0.101
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  Job-WDNCLO : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3

IterationCount=15  IterationTime=250ms  LaunchCount=1  
WarmupCount=5  

```
| Method             | Mean      | Error     | StdDev    | Ratio | RatioSD | Gen0   | Allocated | Alloc Ratio |
|------------------- |----------:|----------:|----------:|------:|--------:|-------:|----------:|------------:|
| PlainYarp          |  79.62 μs |  6.547 μs |  5.467 μs |  1.00 |    0.09 |      - |   5.56 KB |        1.00 |
| StaticKeyAttach    |  82.54 μs |  3.577 μs |  3.345 μs |  1.04 |    0.08 | 0.5482 |    7.2 KB |        1.30 |
| OAuthCacheHit      |  85.18 μs |  2.760 μs |  2.305 μs |  1.07 |    0.07 | 0.6545 |   7.68 KB |        1.38 |
| OAuthCacheHitScrub | 150.23 μs | 37.770 μs | 35.331 μs |  1.89 |    0.45 |      - |   9.53 KB |        1.72 |
| SsePlain           | 177.44 μs | 41.427 μs | 38.751 μs |  2.24 |    0.49 |      - |   7.05 KB |        1.27 |
| SseCredProx        | 204.15 μs | 36.058 μs | 33.728 μs |  2.57 |    0.44 | 1.2500 |  14.28 KB |        2.57 |

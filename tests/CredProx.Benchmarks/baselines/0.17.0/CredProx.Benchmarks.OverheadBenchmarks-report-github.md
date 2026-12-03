```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon)
Intel Core i9-10900KF CPU 3.70GHz (Max: 4.90GHz), 1 CPU, 20 logical and 10 physical cores
.NET SDK 10.0.115
  [Host]     : .NET 10.0.15 (10.0.15, 10.0.1526.53008), X64 RyuJIT x86-64-v3
  Job-WDNCLO : .NET 10.0.15 (10.0.15, 10.0.1526.53008), X64 RyuJIT x86-64-v3

IterationCount=15  IterationTime=250ms  LaunchCount=1  
WarmupCount=5  

```
| Method             | Mean      | Error     | StdDev    | Ratio | RatioSD | Gen0   | Allocated | Alloc Ratio |
|------------------- |----------:|----------:|----------:|------:|--------:|-------:|----------:|------------:|
| PlainYarp          | 114.30 μs | 32.253 μs | 30.170 μs |  1.07 |    0.39 |      - |   5.56 KB |        1.00 |
| StaticKeyAttach    |  85.31 μs |  2.722 μs |  2.546 μs |  0.80 |    0.20 | 0.6793 |   7.22 KB |        1.30 |
| OAuthCacheHit      | 153.54 μs | 34.490 μs | 32.262 μs |  1.43 |    0.47 |      - |   7.69 KB |        1.38 |
| OAuthCacheHitScrub | 114.89 μs | 23.157 μs | 21.661 μs |  1.07 |    0.33 |      - |   9.53 KB |        1.71 |
| SsePlain           | 137.27 μs | 23.834 μs | 22.294 μs |  1.28 |    0.38 |      - |   7.33 KB |        1.32 |
| SseCredProx        | 209.45 μs | 34.147 μs | 31.941 μs |  1.95 |    0.57 | 1.2755 |  14.46 KB |        2.60 |

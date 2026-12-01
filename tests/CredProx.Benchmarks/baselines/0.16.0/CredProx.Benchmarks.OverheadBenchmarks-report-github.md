```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon)
Intel Core i9-10900KF CPU 3.70GHz (Max: 0.80GHz), 1 CPU, 20 logical and 10 physical cores
.NET SDK 10.0.115
  [Host]     : .NET 10.0.15 (10.0.15, 10.0.1526.53008), X64 RyuJIT x86-64-v3
  Job-WDNCLO : .NET 10.0.15 (10.0.15, 10.0.1526.53008), X64 RyuJIT x86-64-v3

IterationCount=15  IterationTime=250ms  LaunchCount=1  
WarmupCount=5  

```
| Method             | Mean      | Error     | StdDev    | Ratio | RatioSD | Gen0   | Gen1   | Allocated | Alloc Ratio |
|------------------- |----------:|----------:|----------:|------:|--------:|-------:|-------:|----------:|------------:|
| PlainYarp          |  99.90 μs | 23.762 μs | 21.065 μs |  1.04 |    0.29 |      - |      - |   5.56 KB |        1.00 |
| StaticKeyAttach    | 138.48 μs | 38.835 μs | 36.326 μs |  1.44 |    0.46 |      - |      - |   7.22 KB |        1.30 |
| OAuthCacheHit      |  84.00 μs |  3.461 μs |  3.238 μs |  0.87 |    0.17 | 0.6614 |      - |   7.68 KB |        1.38 |
| OAuthCacheHitScrub |  95.28 μs |  4.648 μs |  4.348 μs |  0.99 |    0.19 | 0.5682 |      - |   9.54 KB |        1.72 |
| SsePlain           | 134.39 μs | 22.118 μs | 20.689 μs |  1.40 |    0.34 | 0.9470 | 0.9470 |   9.31 KB |        1.67 |
| SseCredProx        | 189.88 μs | 35.500 μs | 33.207 μs |  1.97 |    0.50 | 1.2255 |      - |  13.46 KB |        2.42 |

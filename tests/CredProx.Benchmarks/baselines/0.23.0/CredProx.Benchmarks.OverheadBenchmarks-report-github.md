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
| PlainYarp          |  74.60 μs |  4.841 μs |  4.528 μs |  1.00 |    0.08 |      - |   5.55 KB |        1.00 |
| StaticKeyAttach    |  85.27 μs |  4.229 μs |  3.956 μs |  1.15 |    0.08 | 0.5081 |   7.28 KB |        1.31 |
| OAuthCacheHit      | 102.61 μs | 26.473 μs | 24.763 μs |  1.38 |    0.33 |      - |   7.76 KB |        1.40 |
| OAuthCacheHitScrub | 159.35 μs | 40.487 μs | 37.871 μs |  2.14 |    0.51 |      - |   9.59 KB |        1.73 |
| SsePlain           | 149.51 μs | 22.827 μs | 21.353 μs |  2.01 |    0.30 |      - |   8.92 KB |        1.61 |
| SseCredProx        | 225.65 μs | 34.125 μs | 31.920 μs |  3.03 |    0.45 |      - |  13.28 KB |        2.39 |

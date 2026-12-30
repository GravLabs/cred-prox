```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon)
Intel Core i9-10900KF CPU 3.70GHz (Max: 4.90GHz), 1 CPU, 20 logical and 10 physical cores
.NET SDK 11.0.101
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  Job-WDNCLO : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3

IterationCount=15  IterationTime=250ms  LaunchCount=1  
WarmupCount=5  

```
| Method             | Mean      | Error     | StdDev    | Ratio | RatioSD | Gen0   | Allocated | Alloc Ratio |
|------------------- |----------:|----------:|----------:|------:|--------:|-------:|----------:|------------:|
| PlainYarp          |  79.26 μs |  4.669 μs |  4.368 μs |  1.00 |    0.08 | 0.4464 |   5.55 KB |        1.00 |
| StaticKeyAttach    |  84.52 μs |  7.578 μs |  5.917 μs |  1.07 |    0.09 |      - |   7.21 KB |        1.30 |
| OAuthCacheHit      |  84.50 μs |  3.291 μs |  2.917 μs |  1.07 |    0.07 | 0.7184 |   7.68 KB |        1.39 |
| OAuthCacheHitScrub |  92.44 μs |  3.114 μs |  2.912 μs |  1.17 |    0.07 | 0.7353 |   9.53 KB |        1.72 |
| SsePlain           | 189.33 μs | 33.828 μs | 31.643 μs |  2.40 |    0.41 |      - |   7.08 KB |        1.28 |
| SseCredProx        | 139.63 μs | 15.613 μs | 14.604 μs |  1.77 |    0.20 | 0.8013 |  11.87 KB |        2.14 |

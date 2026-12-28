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
| PlainYarp          | 102.42 μs | 24.036 μs | 21.307 μs |  1.04 |    0.30 |      - |   5.55 KB |        1.00 |
| StaticKeyAttach    | 103.60 μs | 25.358 μs | 23.720 μs |  1.05 |    0.32 |      - |   7.21 KB |        1.30 |
| OAuthCacheHit      | 131.35 μs | 33.339 μs | 31.185 μs |  1.33 |    0.41 |      - |   7.68 KB |        1.38 |
| OAuthCacheHitScrub |  91.58 μs |  2.066 μs |  1.726 μs |  0.93 |    0.19 | 0.8333 |   9.58 KB |        1.73 |
| SsePlain           | 151.40 μs | 27.991 μs | 26.183 μs |  1.54 |    0.41 |      - |   8.13 KB |        1.46 |
| SseCredProx        | 188.09 μs | 20.733 μs | 19.393 μs |  1.91 |    0.43 | 1.2019 |  20.16 KB |        3.63 |

```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon)
Intel Core i9-10900KF CPU 3.70GHz (Max: 0.80GHz), 1 CPU, 20 logical and 10 physical cores
.NET SDK 10.0.115
  [Host]     : .NET 10.0.15 (10.0.15, 10.0.1526.53008), X64 RyuJIT x86-64-v3
  Job-WDNCLO : .NET 10.0.15 (10.0.15, 10.0.1526.53008), X64 RyuJIT x86-64-v3

IterationCount=15  IterationTime=250ms  LaunchCount=1  
WarmupCount=5  

```
| Method             | Mean      | Error     | StdDev    | Ratio | RatioSD | Gen0   | Allocated | Alloc Ratio |
|------------------- |----------:|----------:|----------:|------:|--------:|-------:|----------:|------------:|
| PlainYarp          | 105.77 μs | 27.882 μs | 26.081 μs |  1.05 |    0.34 |      - |   5.55 KB |        1.00 |
| StaticKeyAttach    | 131.22 μs | 40.408 μs | 37.797 μs |  1.31 |    0.46 |      - |   7.28 KB |        1.31 |
| OAuthCacheHit      |  79.17 μs |  1.825 μs |  1.524 μs |  0.79 |    0.17 | 0.6345 |   7.68 KB |        1.38 |
| OAuthCacheHitScrub | 158.52 μs | 38.721 μs | 36.219 μs |  1.58 |    0.49 |      - |   9.53 KB |        1.72 |
| SsePlain           |  95.69 μs |  3.444 μs |  3.221 μs |  0.95 |    0.21 | 0.4223 |   7.25 KB |        1.31 |
| SseCredProx        | 198.02 μs | 35.875 μs | 33.557 μs |  1.97 |    0.53 | 1.2255 |  17.47 KB |        3.15 |

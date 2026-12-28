```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon)
Intel Core i9-10900KF CPU 3.70GHz (Max: 0.80GHz), 1 CPU, 20 logical and 10 physical cores
.NET SDK 11.0.101
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  Job-WDNCLO : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3

IterationCount=15  IterationTime=250ms  LaunchCount=1  
WarmupCount=5  

```
| Method        | Mean      | Error     | StdDev    | Ratio | RatioSD | Gen0   | Allocated | Alloc Ratio |
|-------------- |----------:|----------:|----------:|------:|--------:|-------:|----------:|------------:|
| PlainYarp     |  76.35 μs |  4.212 μs |  3.940 μs |  1.00 |    0.07 | 0.5297 |   5.78 KB |        1.00 |
| OpsNoMetering |  98.78 μs |  4.328 μs |  3.614 μs |  1.30 |    0.08 | 0.6313 |  10.83 KB |        1.87 |
| Metered       | 164.82 μs | 38.371 μs | 35.892 μs |  2.16 |    0.47 |      - |  11.17 KB |        1.93 |
| MeteredUsage  | 176.64 μs | 46.543 μs | 43.536 μs |  2.32 |    0.57 | 1.2755 |   20.3 KB |        3.51 |

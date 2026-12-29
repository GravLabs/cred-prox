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
| PlainYarp     |  75.95 μs |  3.252 μs |  3.042 μs |  1.00 |    0.06 | 0.2867 |   5.79 KB |        1.00 |
| OpsNoMetering | 166.23 μs | 43.905 μs | 41.069 μs |  2.19 |    0.53 |      - |  10.85 KB |        1.88 |
| Metered       | 176.46 μs | 31.314 μs | 29.291 μs |  2.33 |    0.39 |      - |  11.17 KB |        1.93 |
| MeteredUsage  | 122.28 μs | 25.090 μs | 23.469 μs |  1.61 |    0.31 | 1.9231 |   20.3 KB |        3.51 |

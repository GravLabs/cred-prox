```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon)
Intel Core i9-10900KF CPU 3.70GHz (Max: 4.90GHz), 1 CPU, 20 logical and 10 physical cores
.NET SDK 10.0.115
  [Host]     : .NET 10.0.15 (10.0.15, 10.0.1526.53008), X64 RyuJIT x86-64-v3
  Job-WDNCLO : .NET 10.0.15 (10.0.15, 10.0.1526.53008), X64 RyuJIT x86-64-v3

IterationCount=15  IterationTime=250ms  LaunchCount=1  
WarmupCount=5  

```
| Method        | Mean     | Error    | StdDev   | Ratio | RatioSD | Gen0   | Allocated | Alloc Ratio |
|-------------- |---------:|---------:|---------:|------:|--------:|-------:|----------:|------------:|
| PlainYarp     | 112.9 μs | 27.77 μs | 25.98 μs |  1.05 |    0.33 |      - |   5.78 KB |        1.00 |
| OpsNoMetering | 102.8 μs |  3.52 μs |  3.30 μs |  0.95 |    0.20 | 0.8117 |  10.83 KB |        1.87 |
| Metered       | 104.0 μs |  3.40 μs |  3.01 μs |  0.97 |    0.21 | 0.7716 |  11.17 KB |        1.93 |
| MeteredUsage  | 180.5 μs | 36.72 μs | 34.35 μs |  1.68 |    0.48 | 1.3587 |  20.33 KB |        3.52 |

```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon)
Intel Core i9-10900KF CPU 3.70GHz (Max: 4.90GHz), 1 CPU, 20 logical and 10 physical cores
.NET SDK 11.0.101
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  Job-WDNCLO : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3

IterationCount=15  IterationTime=250ms  LaunchCount=1  
WarmupCount=5  

```
| Method        | Mean      | Error     | StdDev    | Ratio | RatioSD | Gen0   | Allocated | Alloc Ratio |
|-------------- |----------:|----------:|----------:|------:|--------:|-------:|----------:|------------:|
| PlainYarp     |  85.88 μs | 16.648 μs | 15.573 μs |  1.03 |    0.25 |      - |   5.78 KB |        1.00 |
| OpsNoMetering | 160.20 μs | 41.256 μs | 38.591 μs |  1.92 |    0.55 |      - |  10.87 KB |        1.88 |
| Metered       | 102.02 μs |  3.400 μs |  3.181 μs |  1.22 |    0.21 | 0.8117 |  11.21 KB |        1.94 |
| MeteredUsage  | 106.65 μs |  2.743 μs |  2.431 μs |  1.28 |    0.21 | 2.1067 |  20.34 KB |        3.52 |

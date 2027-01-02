```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon)
Intel Core i9-10900KF CPU 3.70GHz (Max: 0.80GHz), 1 CPU, 20 logical and 10 physical cores
.NET SDK 11.0.101
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  Job-WDNCLO : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3

IterationCount=15  IterationTime=250ms  LaunchCount=1  
WarmupCount=5  

```
| Method        | Mean      | Error    | StdDev   | Ratio | RatioSD | Gen0   | Allocated | Alloc Ratio |
|-------------- |----------:|---------:|---------:|------:|--------:|-------:|----------:|------------:|
| PlainYarp     |  76.10 μs | 15.22 μs | 14.23 μs |  1.03 |    0.24 |      - |   5.78 KB |        1.00 |
| OpsNoMetering | 113.67 μs | 24.20 μs | 22.63 μs |  1.54 |    0.38 | 0.9191 |  10.86 KB |        1.88 |
| Metered       | 122.38 μs | 26.69 μs | 24.97 μs |  1.65 |    0.42 | 0.9615 |   11.2 KB |        1.94 |
| MeteredUsage  | 183.63 μs | 42.42 μs | 39.68 μs |  2.48 |    0.65 | 1.2755 |  20.36 KB |        3.52 |

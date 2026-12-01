```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon)
Intel Core i9-10900KF CPU 3.70GHz (Max: 0.80GHz), 1 CPU, 20 logical and 10 physical cores
.NET SDK 10.0.115
  [Host]     : .NET 10.0.15 (10.0.15, 10.0.1526.53008), X64 RyuJIT x86-64-v3
  Job-WDNCLO : .NET 10.0.15 (10.0.15, 10.0.1526.53008), X64 RyuJIT x86-64-v3

IterationCount=15  IterationTime=250ms  LaunchCount=1  
WarmupCount=5  

```
| Method        | Mean      | Error    | StdDev   | Ratio | RatioSD | Gen0   | Allocated | Alloc Ratio |
|-------------- |----------:|---------:|---------:|------:|--------:|-------:|----------:|------------:|
| PlainYarp     |  79.19 μs | 11.87 μs | 11.11 μs |  1.02 |    0.19 |      - |   5.78 KB |        1.00 |
| OpsNoMetering | 169.87 μs | 34.25 μs | 32.04 μs |  2.18 |    0.49 |      - |  10.97 KB |        1.90 |
| Metered       | 122.40 μs | 27.38 μs | 25.61 μs |  1.57 |    0.38 | 0.9921 |  11.24 KB |        1.94 |
| MeteredUsage  | 123.73 μs | 28.27 μs | 26.44 μs |  1.59 |    0.39 | 1.9231 |  20.28 KB |        3.51 |

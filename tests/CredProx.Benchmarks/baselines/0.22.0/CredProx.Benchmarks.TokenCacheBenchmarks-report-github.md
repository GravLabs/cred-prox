```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon)
Intel Core i9-10900KF CPU 3.70GHz (Max: 3.89GHz), 1 CPU, 20 logical and 10 physical cores
.NET SDK 11.0.101
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  Job-WDNCLO : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3

IterationCount=15  IterationTime=250ms  LaunchCount=1  
WarmupCount=5  

```
| Method       | Mean            | Error        | StdDev       | Ratio     | RatioSD  | Allocated | Alloc Ratio |
|------------- |----------------:|-------------:|-------------:|----------:|---------:|----------:|------------:|
| CacheHit     |        74.15 ns |     5.570 ns |     5.210 ns |      1.00 |     0.10 |         - |          NA |
| SingleFlight | 1,122,587.63 ns | 5,797.334 ns | 5,422.830 ns | 15,206.58 | 1,000.97 |   23482 B |          NA |

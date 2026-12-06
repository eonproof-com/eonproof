//! Runs the hashing program on a GPU.

use crate::work::Job;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SHADER: &str = include_str!("keccak.wgsl");
/// The shader's workgroup size.
const GROUP: u32 = 256;
/// Workgroups per row of the dispatch grid: a row is 262,144 nonces.
const ROW_GROUPS: u32 = 1024;

pub struct Gpu {
    pub name: String,
    device: wgpu::Device,
    queue: wgpu::Queue,
    pipeline: wgpu::ComputePipeline,
    bind: wgpu::BindGroup,
    job: wgpu::Buffer,
    result: wgpu::Buffer,
    readback: wgpu::Buffer,
    rows: u32,
    max_rows: u32,
    /// The first error the device reported outside a call, if any.
    fault: Arc<Mutex<Option<String>>>,
}

impl Gpu {
    /// Opens the most capable GPU. `batch` is how many nonces to try per pass, rounded to what the device allows.
    pub fn open(batch: u64) -> Result<Gpu, String> {
        pollster::block_on(Self::open_async(batch))
    }

    async fn open_async(batch: u64) -> Result<Gpu, String> {
        let instance = wgpu::Instance::new(wgpu::InstanceDescriptor::new_without_display_handle());
        let adapter = instance
            .request_adapter(&wgpu::RequestAdapterOptions { power_preference: wgpu::PowerPreference::HighPerformance, ..Default::default() })
            .await
            .map_err(|e| format!("no usable GPU was found: {e}"))?;
        let info = adapter.get_info();
        if !adapter.features().contains(wgpu::Features::SHADER_INT64) {
            return Err(format!("the GPU \"{}\" ({:?}) does not offer 64-bit integers in shaders, which this miner needs", info.name, info.backend));
        }
        let (device, queue) = adapter
            .request_device(&wgpu::DeviceDescriptor {
                label: Some("eonproof-miner"),
                required_features: wgpu::Features::SHADER_INT64,
                required_limits: wgpu::Limits::default(),
                ..Default::default()
            })
            .await
            .map_err(|e| format!("cannot open the GPU \"{}\": {e}", info.name))?;

        // Without this a device error ends the whole program; with it, mining stops and says why.
        let fault = Arc::new(Mutex::new(None::<String>));
        let noted = fault.clone();
        device.on_uncaptured_error(Arc::new(move |error: wgpu::Error| {
            if let Ok(mut slot) = noted.lock() {
                slot.get_or_insert_with(|| error.to_string());
            }
        }));

        let module = device.create_shader_module(wgpu::ShaderModuleDescriptor { label: Some("keccak"), source: wgpu::ShaderSource::Wgsl(SHADER.into()) });
        let pipeline = device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
            label: Some("mine"),
            layout: None,
            module: &module,
            entry_point: Some("main"),
            compilation_options: Default::default(),
            cache: None,
        });
        let job = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("job"),
            size: 29 * 8,
            usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let result = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("result"),
            size: 16,
            usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::COPY_SRC,
            mapped_at_creation: false,
        });
        let readback = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("readback"),
            size: 16,
            usage: wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let bind = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("mine"),
            layout: &pipeline.get_bind_group_layout(0),
            entries: &[
                wgpu::BindGroupEntry { binding: 0, resource: job.as_entire_binding() },
                wgpu::BindGroupEntry { binding: 1, resource: result.as_entire_binding() },
            ],
        });

        let max_rows = device.limits().max_compute_workgroups_per_dimension.min(16_384);
        let mut gpu = Gpu { name: format!("{} ({:?})", info.name, info.backend), device, queue, pipeline, bind, job, result, readback, rows: 1, max_rows, fault };
        gpu.set_batch(batch);
        gpu.check()?;
        Ok(gpu)
    }

    fn check(&self) -> Result<(), String> {
        match self.fault.lock().ok().and_then(|slot| slot.clone()) {
            Some(problem) => Err(format!("the GPU reported an error: {}", problem.lines().next().unwrap_or("unknown"))),
            None => Ok(()),
        }
    }

    /// Sets how many nonces a pass tries, rounded to whole rows.
    pub fn set_batch(&mut self, batch: u64) {
        let row = u64::from(ROW_GROUPS) * u64::from(GROUP);
        self.rows = u32::try_from(batch.div_ceil(row)).unwrap_or(u32::MAX).clamp(1, self.max_rows);
    }

    /// Sizes passes to take about `target` each: short passes keep the rest
    /// of the computer's display responsive while mining.
    pub fn tune(&mut self, target: Duration) -> Result<(), String> {
        let job = Job::new(crate::sample_header(u64::MAX));
        self.set_batch(1 << 20);
        self.search(&job, 0)?; // the first pass includes one-off set-up
        for _ in 0..4 {
            let began = Instant::now();
            self.search(&job, 0)?;
            let took = began.elapsed().as_secs_f64().max(1e-4);
            self.set_batch((self.batch() as f64 * target.as_secs_f64() / took) as u64);
        }
        Ok(())
    }

    /// Nonces tried by one call to `search`.
    pub fn batch(&self) -> u64 {
        u64::from(ROW_GROUPS) * u64::from(self.rows) * u64::from(GROUP)
    }

    /// Tries `batch()` nonces from `first`. Returns one that the GPU says
    /// satisfies the job, if any; the caller must check it.
    pub fn search(&self, job: &Job, first: u64) -> Result<Option<u64>, String> {
        let row = u64::from(ROW_GROUPS) * u64::from(GROUP);
        let mut words = [0u64; 29];
        words[..25].copy_from_slice(&job.state);
        words[25] = first;
        words[26] = (job.target >> 64) as u64;
        words[27] = job.target as u64;
        words[28] = row;
        self.queue.write_buffer(&self.job, 0, bytemuck::cast_slice(&words));
        self.queue.write_buffer(&self.result, 0, &[0u8; 16]);

        let mut encoder = self.device.create_command_encoder(&wgpu::CommandEncoderDescriptor { label: Some("mine") });
        {
            let mut pass = encoder.begin_compute_pass(&wgpu::ComputePassDescriptor { label: Some("mine"), timestamp_writes: None });
            pass.set_pipeline(&self.pipeline);
            pass.set_bind_group(0, &self.bind, &[]);
            pass.dispatch_workgroups(ROW_GROUPS, self.rows, 1);
        }
        encoder.copy_buffer_to_buffer(&self.result, 0, &self.readback, 0, 16);
        self.queue.submit([encoder.finish()]);

        let (sent, received) = std::sync::mpsc::channel();
        self.readback.slice(..).map_async(wgpu::MapMode::Read, move |outcome| {
            let _ = sent.send(outcome);
        });
        self.device.poll(wgpu::PollType::wait_indefinitely()).map_err(|e| format!("the GPU stopped answering: {e}"))?;
        received.recv().map_err(|_| "the GPU returned nothing".to_string())?.map_err(|e| format!("cannot read the GPU's answer: {e}"))?;
        let found = {
            let view = self.readback.slice(..).get_mapped_range().map_err(|e| format!("cannot read the GPU's answer: {e}"))?;
            let words: [u32; 4] = bytemuck::pod_read_unaligned(&view[..16]);
            (words[0] > 0).then(|| u64::from(words[1]) | (u64::from(words[2]) << 32))
        };
        self.readback.unmap();
        self.check()?;
        Ok(found)
    }
}

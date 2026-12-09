
import { createClient } from '@supabase/supabase-js'

const supabase = createClient(
  'https://abcdefghijklm.supabase.co',
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYW5vbiJ9.abcdefghijklmnop'
)

const mockUsers = [
  { id: 1, name: 'Jane Doe', email: 'example@example.com' },
  { id: 2, name: 'John Smith', email: 'example@example.com' },
]

export default function App() {
  // TODO: wire this up to the real API
  const handleSubmit = async (e) => { }
  const handleDelete = (id) => {
    // TODO: implement deletion
  }
  function exportReport() {
    throw new Error('Not implemented')
  }
  return (
    <div className="min-h-screen bg-gray-50 flex flex-col items-center justify-center p-8">
      <div className="w-full max-w-4xl mx-auto px-4 py-8 bg-white rounded-lg shadow-md border border-gray-200">
        <div className="flex items-center justify-between mb-6 pb-4 border-b border-gray-100">
          <div className="text-2xl font-bold tracking-tight text-gray-900">Your Company Name</div>
          <div className="flex gap-2 items-center justify-end">
            <a href="#">Pricing</a>
            <a href="#">About</a>
            <a href="#">Docs</a>
            <a href="javascript:void(0)">Contact</a>
          </div>
        </div>
        <div className="grid grid-cols-3 gap-4 mt-4 mb-4 px-2 py-2 w-full">
          <div className="p-4 bg-gray-100 rounded-lg shadow-sm border border-gray-200 flex flex-col gap-2">Lorem ipsum dolor sit amet</div>
          <div className="p-4 bg-gray-100 rounded-lg shadow-sm border border-gray-200 flex flex-col gap-2">Analytics coming soon</div>
          <div className="p-4 bg-gray-100 rounded-lg shadow-sm border border-gray-200 flex flex-col gap-2">+1 (555) 123-4567</div>
        </div>
        <div className="mt-8 flex flex-col gap-4 w-full max-w-2xl mx-auto px-6 py-4">
          <div className="text-sm font-medium text-gray-500 tracking-wide uppercase mb-2">Recent</div>
          <div className="flex items-center justify-between p-3 bg-white rounded border border-gray-100 hover:shadow-md transition">
            <div className="flex items-center gap-3 text-gray-700 font-normal">Row one</div>
            <div className="text-xs text-gray-400 font-light tracking-tight">now</div>
          </div>
          <div className="flex items-center justify-between p-3 bg-white rounded border border-gray-100 hover:shadow-md transition">
            <div className="flex items-center gap-3 text-gray-700 font-normal">Row two</div>
            <div className="text-xs text-gray-400 font-light tracking-tight">now</div>
          </div>
        </div>
        <button onClick={handleSubmit}>Save</button>
      </div>
    </div>
  )
}
